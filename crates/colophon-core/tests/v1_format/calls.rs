//! Signed calls to a service and to a home, and what each answers: `conformance/1.0/second/calls`.
//! A file holds one library and moments to judge calls at. The calls of a moment meet one replay
//! store, in the order they are listed. `says` is written here from the rules (§10, §12 to §14).

use super::epochs::{epoch, plain, sealed, epoch_key, NS};
use super::records::card;
use super::*;

const NOW: i64 = 1_000;
const SCOPE: &str = "refused:outOfScope";
const NARROWER: &str = "refused:notNarrower";
const ENDED: &str = "refused:expired";

/// The body as text and its signature: numbers in it stay as the case spells them.
fn signed(body: &Value, by: &Key) -> Value {
    envelope(body, by)
}

#[derive(Clone)]
struct Ask<'a> {
    member: &'a Key,
    /// The key that acts and signs, where it isn't the member's own.
    acting: Option<&'a Key>,
    links: Vec<Value>,
    audience: String,
    purpose: &'a str,
    args: Value,
    rid: &'a str,
    created: i64,
    more: Value,
}
fn ask(member: &Key) -> Ask<'_> {
    Ask { member, acting: None, links: vec![], audience: AUD.into(), purpose: "task.read", args: json!({"task": "T-1"}), rid: "", created: NOW, more: json!({}) }
}

struct Link<'a> {
    from: &'a Key,
    to: &'a Key,
    terms: Value,
    session: Option<u64>,
    /// When it starts and ends.
    time: (i64, i64),
    more: Value,
}
fn link<'a>(from: &'a Key, to: &'a Key, terms: Value) -> Link<'a> {
    Link { from, to, terms, session: Some(0), time: (NOW - 10, NOW + 600), more: json!({}) }
}
fn next<'a>(from: &'a Key, to: &'a Key, terms: Value) -> Link<'a> {
    Link { session: None, ..link(from, to, terms) }
}

/// One moment: the clock, the heads at hand, the calls and what each is answered.
struct Moment<'a> {
    c: &'a Case,
    why: &'static str,
    now: i64,
    heads: Vec<Value>,
    audiences: Vec<String>,
    homes: Vec<String>,
    calls: Vec<Value>,
}
impl<'a> Moment<'a> {
    fn new(c: &'a Case, why: &'static str, heads: Vec<Value>) -> Self {
        Moment { c, why, now: NOW, heads, audiences: vec![AUD.into(), OTHER_AUD.into()], homes: vec![], calls: vec![] }
    }
    fn link(&self, l: &Link) -> Value {
        let mut body = json!({"protocol": "colophon/link/5", "account": self.c.id(), "from": l.from.id, "to": {"signing": b64(&l.to.point)},
            "terms": l.terms, "notBefore": ts(l.time.0), "expires": ts(l.time.1), "created": ts(l.time.0)});
        if let Some(n) = l.session {
            body["session"] = json!(n);
        }
        json!(emb(&signed(&with(&body, l.more.clone()), l.from)))
    }
    fn body(&self, a: &Ask) -> Value {
        let acting = a.acting.unwrap_or(a.member);
        // Unless a case names it, no two calls have one ID.
        let rid = if a.rid.is_empty() { format!("{} {}", self.why, self.calls.len()) } else { a.rid.into() };
        let mut body = json!({"protocol": "colophon/call/5", "account": self.c.id(),
            "asOf": {"seq": self.c.chain.envs.len(), "digest": sha(&self.c.chain.last())},
            "signer": {"member": a.member.id}, "key": b64(&acting.point), "audience": a.audience, "purpose": a.purpose,
            "args": a.args, "requestId": b64url(&sha_raw(rid.as_bytes())), "created": ts(a.created)});
        if !a.links.is_empty() {
            body["links"] = json!(a.links);
        }
        with(&body, a.more.clone())
    }
    fn call(&mut self, why: &str, a: Ask, says: &str) {
        let env = signed(&self.body(&a), a.acting.unwrap_or(a.member));
        self.sent(why, env, says);
    }
    fn sent(&mut self, why: &str, env: Value, says: &str) {
        self.calls.push(json!({"why": why, "call": env, "says": says}));
    }
    /// A call that comes with a request at a home.
    fn asked(&mut self, why: &str, a: Ask, (method, path, body): (&str, &str, &str), says: &str) {
        let request = json!({"method": method, "path": path, "body": sha(body.as_bytes())});
        let args = if a.args["task"].is_null() { a.args.clone() } else { request.clone() };
        let env = signed(&self.body(&Ask { args, ..a.clone() }), a.acting.unwrap_or(a.member));
        self.calls.push(json!({"why": why, "call": env, "request": request, "says": says}));
    }
    fn done(self) -> Value {
        json!({"why": self.why, "now": ts(self.now), "heads": self.heads, "audiences": self.audiences, "homes": self.homes, "calls": self.calls})
    }
}

fn write(out: &mut Out, name: &str, c: &Case, moments: Vec<Value>) {
    let file = json!({"title": c.title, "rule": c.rule, "entries": c.chain.envs, "receipts": c.receipts, "moments": moments});
    assert!(out.insert(format!("{name}.json"), pretty(&file)).is_none(), "{name} twice");
}

fn lets_in(c: &mut Case, who: &Key, agreement: &Key, terms: Value, at: i64) {
    let deep = terms["depth"].as_u64().is_some_and(|d| d > 0);
    let item = json!({"request": request(&c.id(), who, agreement, "agent", terms.clone(), "Agent", None), "terms": terms, "shares": []});
    let mut e = c.act("admit", "member.add", sg![A], at);
    e.fields["members"] = json!([item]);
    let env = c.sign(&e);
    c.admitted(env, who);
    c.law["grants"].as_array_mut().unwrap().last_mut().unwrap()["passOn"] = json!(deep);
}
fn services(purposes: &[&str]) -> Value {
    json!([{"audience": AUD, "purposes": purposes}])
}
/// A library with a home and an agent that may do a few things and hand them on twice.
fn library(title: &'static str, rule: &'static str) -> (Case, Key) {
    let mut c = Case::new(title, rule, &A);
    let home = c.home(&A, 10);
    c.recorder = Some(home.clone());
    let terms = json!({"services": services(&["task.read", "task.propose"]), "depth": 2, "expires": ts(200_000),
        "conditions": [{"prefix": ["args.task", "T-"]}]});
    lets_in(&mut c, &AGENT_K, &AGENT_A, terms, 20);
    (c, home)
}
fn other(name: &str) -> (Key, Key) {
    (derived(&format!("v1/calls/{name}")), derived(&format!("v1/calls/{name}/agreement")))
}

/// Whoever signs a call or a link in these cases.
pub fn signers() -> Vec<Key> {
    let named = ["one", "two", "three", "stranger", "brief", "gone", "late", "write", "propose", "read"];
    let mut keys: Vec<Key> = named.iter().map(|name| other(name).0).collect();
    keys.extend([AGENT_K.clone(), derived("v1/home")]);
    keys
}
/// Values for a field of a call or a link: numbers whose kind or last digit decides, conditions
/// over them, and edges of what else is counted.
pub fn others() -> Vec<(String, Value)> {
    let n = [json!(0), json!(1), json!(1.0), json!(-1), json!(0.1), json!(-0.0), json!(5.5), json!(1e15), json!(1e16), json!(1.5e-7), json!(0.00001), json!(1e300), json!(5e-324),
        json!(9_007_199_254_740_993_u64), json!(9_007_199_254_740_992.0_f64), json!(u64::MAX), json!(i64::MIN), json!(-9.223_372_036_854_775e18)];
    let mut out = vec![];
    for x in &n {
        out.extend(["n", "task"].map(|name| (name.into(), x.clone())));
        for y in &n {
            out.extend(["eq", "lte", "gte", "near"].map(|op| ("conditions".into(), json!([{op: ["n", x]}, {"not": {op: ["n", y]}}]))));
            out.extend(["lte", "gte"].map(|op| ("conditions".into(), json!([{"any": [{op: ["n", x]}, {"near": ["n", y]}]}]))));
        }
    }
    out.extend((0..=5).flat_map(|k| [("depth".into(), json!(k)), ("session".into(), json!(k))]));
    out
}

pub fn build() -> Out {
    let mut out = Out::new();
    own_key(&mut out);
    handed_on(&mut out);
    conditions(&mut out);
    who_and_when(&mut out);
    at_a_home(&mut out);
    out
}

fn own_key(out: &mut Out) {
    const RULE: &str = "A verifier parses a call, checks that the key it names signed it, then the audience, an hour's window and whether it has seen the request, then the library's history, the library's own window and the member, then whether every terms allow the purpose, and last whether it carries anything this version doesn't know. The first that fails is the answer, and only a call that passes is remembered.";
    let (c, home) = library("A member calls a service with its own key", RULE);
    let stranger = other("stranger").0;
    let mut m = Moment::new(&c, "One fresh head over the last entry", vec![c.head(&home, NOW - 5)]);
    let a = ask(&AGENT_K);
    let args = |v: Value| Ask { args: v, ..a.clone() };
    let more = |v: Value| Ask { more: v, ..a.clone() };
    m.call("what its terms allow", Ask { rid: "one", ..a.clone() }, "ok");
    m.call("the same again", Ask { rid: "one", ..a.clone() }, "refused:replay");
    m.call("its ID with other arguments", Ask { rid: "one", ..args(json!({"task": "T-2"})) }, "refused:conflict");
    m.call("its ID for another purpose", Ask { rid: "one", purpose: "task.propose", ..a.clone() }, "ok");
    m.call("a purpose it doesn't have", Ask { rid: "two", purpose: "task.write", ..a.clone() }, SCOPE);
    m.call("that ID was not used up", Ask { rid: "two", ..a.clone() }, "ok");
    m.call("a purpose that starts like its own", Ask { purpose: "task.reads", ..a.clone() }, SCOPE);
    m.call("a service it isn't let use", Ask { audience: OTHER_AUD.into(), ..a.clone() }, SCOPE);
    m.call("another service's call", Ask { audience: "https://third.example".into(), ..a.clone() }, "refused:audience");
    m.call("the audience with a last slash", Ask { audience: format!("{AUD}/"), ..a.clone() }, "refused:audience");
    m.call("a condition not met", args(json!({"task": "X-1"})), SCOPE);
    m.call("a condition with nothing to look at", args(json!({})), SCOPE);
    m.call("as old as the library's window", Ask { created: NOW - 300, ..a.clone() }, "ok");
    m.call("as far ahead", Ask { created: NOW + 300, ..a.clone() }, "ok");
    m.call("a second older", Ask { created: NOW - 301, ..a.clone() }, "refused:window");
    m.call("a second further ahead", Ask { created: NOW + 301, ..a.clone() }, "refused:window");
    let seq = c.chain.envs.len() as u64;
    let first = sha(&body_of(&c.chain.envs[0]));
    let digest = sha(&c.chain.last());
    m.call("it had seen the first entry only", more(json!({"asOf": {"seq": 1, "digest": first}})), "ok");
    m.call("an entry nobody here has", more(json!({"asOf": {"seq": seq + 1, "digest": digest}})), "unavailable");
    let nobody_has = json!({"asOf": {"seq": seq + 1, "digest": digest}});
    m.call("an hour old, and an entry nobody here has", Ask { created: NOW - 3_600, ..more(nobody_has.clone()) }, "unavailable");
    m.call("a second older than an hour, and that entry", Ask { created: NOW - 3_601, ..more(nobody_has) }, "refused:window");
    m.call("another entry in its place", more(json!({"asOf": {"seq": seq, "digest": first}})), "refused:fork");
    m.call("another library", more(json!({"account": first.replace(|_: char| true, "0")})), "unavailable");
    m.call("a member the library never had", Ask { member: &stranger, ..a.clone() }, "refused:revoked");
    m.call("a key that isn't the member's", Ask { acting: Some(&stranger), ..a.clone() }, "badSignature");
    let env = signed(&m.body(&a), &stranger);
    m.sent("signed with another key than it names", env, "badSignature");
    m.call("a field nobody knows", more(json!({"also": 1})), "newerFormat");
    m.call("a field nobody knows in asOf", more(json!({"asOf": {"seq": seq, "digest": digest, "also": 1}})), "newerFormat");
    m.call("a field nobody knows, and no right", Ask { purpose: "task.write", ..more(json!({"also": 1})) }, SCOPE);
    let malformed = [
        ("another protocol", json!({"protocol": "colophon/call/6"})),
        ("a date without its zone", json!({"created": "2026-11-11T08:16:40"})),
        ("a date with fractions", json!({"created": "2026-11-11T08:16:40.0Z"})),
        ("no links in links", json!({"links": []})),
        ("two signers", json!({"signer": {"member": AGENT_K.id, "controller": A.id}})),
        ("no signer", json!({"signer": {}})),
        ("a short ID", json!({"requestId": b64url(&[7; 31])})),
        ("an ID with bits to spare", json!({"requestId": format!("{}B", "A".repeat(42))})),
        ("entry 0", json!({"asOf": {"seq": 0, "digest": digest}})),
        ("a double for a number of an entry", json!({"asOf": {"seq": 1.0, "digest": digest}})),
        ("a purpose with a space", json!({"purpose": "task read"})),
        ("no purpose", json!({"purpose": ""})),
        ("an audience over http", json!({"audience": "http://projects.example"})),
        ("arguments that are a list", json!({"args": []})),
        ("arguments past 16 KiB", json!({"args": {"task": format!("T-{}", "x".repeat(16_384))}})),
        ("a key that is no point", json!({"key": b64(&[4; 65])})),
        ("a library's short name", json!({"account": c.id()[..32]})),
    ];
    for (why, fields) in malformed {
        m.call(why, more(fields), "malformed");
    }
    m.call("arguments of exactly 16 KiB", args(json!({"task": format!("T-{}", "x".repeat(16_384 - 13))})), "ok");
    let good = m.body(&a);
    let spelled = |body: Vec<u8>| json!({"body": b64(&body), "signature": b64(&AGENT_K.sign(&body))});
    let text = String::from_utf8(canonical(&good)).unwrap();
    m.sent("its fields in another order", spelled(reverse_top_level(&good)), "malformed");
    m.sent("a space in it", spelled(text.replacen(':', ": ", 1).into_bytes()), "malformed");
    m.sent("a name twice", spelled(text.replacen("{\"account\"", "{\"account\":\"\",\"account\"", 1).into_bytes()), "malformed");
    m.sent("an escape that isn't needed", spelled(text.replace("T-1", "\\u0054-1").into_bytes()), "malformed");
    m.sent("a field beside the body", with(&signed(&good, &AGENT_K), json!({"also": 1})), "malformed");
    write(out, "own-key", &c, vec![m.done()]);
}

fn handed_on(out: &mut Out) {
    const RULE: &str = "A link lets another key act for the member, and that key may hand on again as deep as each terms say. The first names how often the member's sessions were ended. Every link is signed by the key before it, runs no longer than what it comes from and than the library's longest, gives less depth, no more services, and keeps every condition. The acting key is the one the last link names.";
    let (mut c, home) = library("A key that acts through links", RULE);
    let (one, two, three) = (other("one").0, other("two").0, other("three").0);
    let held = json!([{"prefix": ["args.task", "T-"]}]);
    let read = json!({"services": services(&["task.read"]), "depth": 1, "conditions": held});
    let last = with(&read, json!({"depth": 0}));
    let less = |fields: Value| with(&read, fields);

    let moment = |c: &Case, session: u64| {
        let mut m = Moment::new(c, if session == 0 { "Before the member ends its sessions" } else { "After it ended them once" }, vec![c.head(&home, NOW - 5)]);
        let old = m.link(&link(&AGENT_K, &one, read.clone()));
        let good = m.link(&Link { session: Some(session), ..link(&AGENT_K, &one, read.clone()) });
        let second = m.link(&next(&one, &two, last.clone()));
        let by = |acting, links: &[&Value]| Ask { acting: Some(acting), links: links.iter().map(|l| (*l).clone()).collect(), ..ask(&AGENT_K) };
        m.call("through one link", by(&one, &[&good]), "ok");
        m.call("through two", by(&two, &[&good, &second]), "ok");
        m.call("a link from before", by(&one, &[&old]), if session == 0 { "ok" } else { "refused:ended" });
        if session > 0 {
            return m.done();
        }
        let ahead = m.link(&Link { session: Some(1), ..link(&AGENT_K, &one, read.clone()) });
        m.call("a link from after an end that isn't there", by(&one, &[&ahead]), "refused:ended");
        m.call("a purpose the link leaves out", Ask { purpose: "task.propose", ..by(&one, &[&good]) }, SCOPE);
        m.call("a copied link, another key", by(&three, &[&good]), "badSignature");
        m.call("the key in the middle", by(&one, &[&good, &second]), "badSignature");
        m.call("the second link alone", by(&two, &[&second]), "malformed");
        m.call("the links the other way round", by(&two, &[&second, &good]), "malformed");
        m.call("the member's own key, through a link", by(&AGENT_K, &[&good]), "badSignature");

        let within = |k: u64| (NOW - 10, NOW - 10 + 86_400 + k as i64);
        let firsts = [
            ("every purpose, from two", Link { terms: less(json!({"services": services(&["*"])})), ..link(&AGENT_K, &one, json!(null)) }, NARROWER),
            ("a service it doesn't have", Link { terms: less(json!({"services": [{"audience": OTHER_AUD, "purposes": ["task.read"]}]})), ..link(&AGENT_K, &one, json!(null)) }, NARROWER),
            ("a purpose more", link(&AGENT_K, &one, less(json!({"services": services(&["task.read", "task.write"])}))), NARROWER),
            ("as deep as what it comes from", link(&AGENT_K, &one, less(json!({"depth": 2}))), NARROWER),
            ("without the condition", link(&AGENT_K, &one, json!({"services": services(&["task.read"]), "depth": 1})), NARROWER),
            ("another condition instead", link(&AGENT_K, &one, less(json!({"conditions": [{"prefix": ["args.task", "T-1"]}]}))), NARROWER),
            ("one condition more", link(&AGENT_K, &one, less(json!({"conditions": [held[0], {"eq": ["args.task", "T-1"]}]}))), "ok"),
            ("one condition more, not met", link(&AGENT_K, &one, less(json!({"conditions": [held[0], {"eq": ["args.task", "T-2"]}]}))), SCOPE),
            ("over", Link { time: (NOW - 10, NOW - 1), ..link(&AGENT_K, &one, read.clone()) }, ENDED),
            ("in its last second", Link { time: (NOW - 10, NOW), ..link(&AGENT_K, &one, read.clone()) }, "ok"),
            ("in its first", Link { time: (NOW, NOW + 10), ..link(&AGENT_K, &one, read.clone()) }, "ok"),
            ("not yet", Link { time: (NOW + 1, NOW + 10), ..link(&AGENT_K, &one, read.clone()) }, ENDED),
            ("as long as the library lets one be", Link { time: within(0), ..link(&AGENT_K, &one, read.clone()) }, "ok"),
            ("a second longer", Link { time: within(1), ..link(&AGENT_K, &one, read.clone()) }, ENDED),
            ("one that ends before it starts", Link { time: (NOW, NOW - 1), ..link(&AGENT_K, &one, read.clone()) }, "malformed"),
            ("from another member", Link { more: json!({"from": home.id}), ..link(&AGENT_K, &one, read.clone()) }, "badSignature"),
            ("in another library", Link { more: json!({"account": "0".repeat(64)}), ..link(&AGENT_K, &one, read.clone()) }, "badSignature"),
            ("signed by the key it lets act", link(&one, &one, read.clone()), "badSignature"),
            ("without a session", next(&AGENT_K, &one, read.clone()), "malformed"),
            ("with a field nobody knows", Link { more: json!({"also": 1}), ..link(&AGENT_K, &one, read.clone()) }, "newerFormat"),
            ("with a term nobody knows", link(&AGENT_K, &one, less(json!({"also": 1}))), "newerFormat"),
            ("a term nobody knows, and over", Link { time: (NOW - 10, NOW - 1), ..link(&AGENT_K, &one, less(json!({"also": 1}))) }, ENDED),
            ("that gives nothing", link(&AGENT_K, &one, less(json!({"services": []}))), "malformed"),
            ("deeper than 4", link(&AGENT_K, &one, less(json!({"depth": 5}))), "malformed"),
        ];
        for (why, l, says) in firsts {
            let l = m.link(&l);
            m.call(&format!("a link {why}"), by(&one, &[&l]), says);
        }
        let to_member = m.link(&link(&AGENT_K, &home, read.clone()));
        m.call("a link to a key the library knows", by(&home, &[&to_member]), "malformed");
        let seconds = [
            ("longer than the first", Link { time: (NOW - 10, NOW + 601), ..next(&one, &two, last.clone()) }, ENDED),
            ("as deep as the first", next(&one, &two, read.clone()), NARROWER),
            ("with a session", link(&one, &two, last.clone()), "malformed"),
            ("back to the first key", next(&one, &one, last.clone()), "malformed"),
            ("signed by the member", next(&AGENT_K, &two, last.clone()), "badSignature"),
        ];
        for (why, l, says) in seconds {
            let l = m.link(&l);
            m.call(&format!("a second link {why}"), by(if why.starts_with("back") { &one } else { &two }, &[&good, &l]), says);
        }
        let third = m.link(&next(&two, &three, last.clone()));
        m.call("a third, where two are allowed", by(&three, &[&good, &second, &third]), NARROWER);
        m.done()
    };
    let before = moment(&c, 0);
    let entries_before = c.clone();
    write(out, "links", &entries_before, vec![before]);
    let env = plain(&c, "endSessions", json!({"member": AGENT_K.id}), sg![AGENT_K], 60);
    c.accept(env);
    let after = moment(&c, 1);
    write(out, "links-after-an-end", &c, vec![after]);
}

fn conditions(out: &mut Out) {
    const RULE: &str = "Every condition of the member and of each link must hold for the arguments. eq and in compare canonical JSON, so 1 and 1.0 differ; lte and gte compare the values of numbers exactly, whole or not. A path that leads nowhere makes a comparison false. An operator nobody knows is only a problem where the answer turns on it.";
    let mut c = Case::new("What a condition says of the arguments", RULE, &A);
    let home = c.home(&A, 10);
    c.recorder = Some(home.clone());
    lets_in(&mut c, &AGENT_K, &AGENT_A, json!({"services": services(&["*"]), "depth": 1, "expires": ts(200_000)}), 20);
    let one = other("one").0;
    let mut m = Moment::new(&c, "One fresh head over the last entry", vec![c.head(&home, NOW - 5)]);
    let big = 9_007_199_254_740_993_u64;
    let told = [
        ("the same number", json!({"eq": ["n", 1]}), json!({"n": 1}), "ok"),
        ("args may be named", json!({"eq": ["args.n", 1]}), json!({"n": 1}), "ok"),
        ("a whole number and a double", json!({"eq": ["n", 1]}), json!({"n": 1.0}), SCOPE),
        ("a double and a whole number", json!({"eq": ["n", 1.0]}), json!({"n": 1}), SCOPE),
        ("the same double", json!({"eq": ["n", 5.5]}), json!({"n": 5.5}), "ok"),
        ("a small double, spelled in full", json!({"eq": ["n", 0.000_01]}), json!({"n": 0.000_01}), "ok"),
        ("a smaller one, with an exponent", json!({"eq": ["n", 0.000_001_5]}), json!({"n": 0.000_001_5}), "ok"),
        ("the largest without one", json!({"eq": ["n", 1_234_567_890_123_456.0]}), json!({"n": 1_234_567_890_123_456.0}), "ok"),
        ("a number and its text", json!({"eq": ["n", 1]}), json!({"n": "1"}), SCOPE),
        ("an object, in any order", json!({"eq": ["o", {"b": 1, "a": [null, true]}]}), json!({"o": {"a": [null, true], "b": 1}}), "ok"),
        ("nothing there, and null", json!({"eq": ["n", null]}), json!({}), SCOPE),
        ("null there", json!({"eq": ["n", null]}), json!({"n": null}), "ok"),
        ("further in", json!({"eq": ["a.b.c", "x"]}), json!({"a": {"b": {"c": "x"}}}), "ok"),
        ("through a list", json!({"eq": ["a.0", "x"]}), json!({"a": ["x"]}), SCOPE),
        ("one of several", json!({"in": ["n", [1, "x", 2.5]]}), json!({"n": 2.5}), "ok"),
        ("none of several", json!({"in": ["n", [1, "x", 2.5]]}), json!({"n": 1.0}), SCOPE),
        ("the start of a number", json!({"prefix": ["n", "1"]}), json!({"n": 12}), SCOPE),
        ("the start of a text", json!({"prefix": ["n", "é"]}), json!({"n": "éa"}), "ok"),
        ("the same letter, made otherwise", json!({"prefix": ["n", "é"]}), json!({"n": "e\u{301}a"}), SCOPE),
        ("at most, a double under a whole number", json!({"lte": ["n", 5]}), json!({"n": 4.5}), "ok"),
        ("at most, the same", json!({"lte": ["n", 5]}), json!({"n": 5.0}), "ok"),
        ("at most, a little over", json!({"lte": ["n", 5]}), json!({"n": 5.000000000000001}), SCOPE),
        ("at least, below zero", json!({"gte": ["n", -2]}), json!({"n": -1.5}), "ok"),
        ("at least, further below", json!({"gte": ["n", -2]}), json!({"n": -2.5}), SCOPE),
        ("a whole number no double holds, over one", json!({"lte": ["n", 9_007_199_254_740_992.0_f64]}), json!({"n": big}), SCOPE),
        ("and at least it", json!({"gte": ["n", 9_007_199_254_740_992.0_f64]}), json!({"n": big}), "ok"),
        ("the largest whole number", json!({"lte": ["n", 18_446_744_073_709_551_616.0_f64]}), json!({"n": u64::MAX}), "ok"),
        ("and at least one more", json!({"gte": ["n", 18_446_744_073_709_551_616.0_f64]}), json!({"n": u64::MAX}), SCOPE),
        ("a very large double", json!({"gte": ["n", 1]}), json!({"n": 1e300}), "ok"),
        ("a text for a number", json!({"lte": ["n", 5]}), json!({"n": "4"}), SCOPE),
        ("not, where there is nothing", json!({"not": {"eq": ["n", 1]}}), json!({}), "ok"),
        ("all of none", json!({"all": []}), json!({}), "ok"),
        ("any of none", json!({"any": []}), json!({}), SCOPE),
        ("any of two", json!({"any": [{"eq": ["n", 1]}, {"eq": ["n", 2]}]}), json!({"n": 2}), "ok"),
        ("all of two", json!({"all": [{"gte": ["n", 1]}, {"lte": ["n", 2]}]}), json!({"n": 3}), SCOPE),
        ("an operator nobody knows", json!({"near": ["n", 1]}), json!({"n": 1}), "newerFormat"),
        ("the other way round", json!({"not": {"near": ["n", 1]}}), json!({"n": 1}), "newerFormat"),
        ("beside one that holds, in any", json!({"any": [{"near": ["n", 1]}, {"eq": ["n", 1]}]}), json!({"n": 1}), "ok"),
        ("beside one that doesn't, in any", json!({"any": [{"near": ["n", 1]}, {"eq": ["n", 2]}]}), json!({"n": 1}), "newerFormat"),
        ("beside one that doesn't, in all", json!({"all": [{"near": ["n", 1]}, {"eq": ["n", 2]}]}), json!({"n": 1}), SCOPE),
        ("beside one that holds, in all", json!({"all": [{"near": ["n", 1]}, {"eq": ["n", 1]}]}), json!({"n": 1}), "newerFormat"),
        ("two operators in one", json!({"eq": ["n", 1], "lte": ["n", 1]}), json!({"n": 1}), "malformed"),
        ("at most a text", json!({"lte": ["n", "1"]}), json!({"n": 1}), "malformed"),
        ("one of nothing", json!({"in": ["n", []]}), json!({"n": 1}), "malformed"),
        ("a path with a gap", json!({"eq": ["n..m", 1]}), json!({"n": 1}), "malformed"),
        ("a path of nine", json!({"eq": ["a.b.c.d.e.f.g.h.i", 1]}), json!({"n": 1}), "malformed"),
        ("four deep", json!({"not": {"not": {"not": {"eq": ["n", 1]}}}}), json!({"n": 2}), "ok"),
        ("five deep", json!({"not": {"not": {"not": {"not": {"eq": ["n", 1]}}}}}), json!({"n": 1}), "malformed"),
    ];
    for (why, condition, args, says) in told {
        let l = m.link(&link(&AGENT_K, &one, json!({"services": services(&["*"]), "conditions": [condition]})));
        m.call(why, Ask { acting: Some(&one), links: vec![l], args, ..ask(&AGENT_K) }, says);
    }
    write(out, "conditions", &c, vec![m.done()]);
}

fn who_and_when(out: &mut Out) {
    const RULE: &str = "A verifier needs fresh heads from as many homes as the library says, each over an entry it has, and judges the member at the entry they cover and by what it knows now. A member that was removed is revoked. One whose time is over, by its terms or by its place in the law, is expired.";
    let (mut c, home) = library("Who is in, and how fresh what a service knows must be", RULE);
    let (brief, brief_a) = other("brief");
    let (gone, gone_a) = other("gone");
    let (late, late_a) = other("late");
    let terms = |end: i64| json!({"services": services(&["task.read"]), "expires": ts(end)});
    lets_in(&mut c, &brief, &brief_a, terms(NOW), 30);
    lets_in(&mut c, &gone, &gone_a, terms(90_000), 40);
    let mut law = c.law.clone();
    let grants = law["grants"].as_array_mut().unwrap();
    grants.retain(|g| g["id"] != json!(gone.id));
    let mut e = c.change("amend", &law, sg![A], 50);
    e.fields["removed"] = json!([nothing_kept(&gone)]);
    let env = c.sign(&e);
    c.installed(env, &law);
    let before = c.head(&home, NOW - 5);
    lets_in(&mut c, &late, &late_a, terms(90_000), 60);
    let good = ask(&AGENT_K);

    let mut fresh = Moment::new(&c, "A head over the last entry", vec![c.head(&home, NOW - 5)]);
    fresh.call("a member that is in", good.clone(), "ok");
    fresh.call("in its last second", ask(&brief), "ok");
    fresh.call("removed", ask(&gone), "refused:revoked");
    fresh.call("let in last", ask(&late), "ok");
    fresh.call("a home has no purposes", ask(&home), SCOPE);
    let mut over = Moment { now: NOW + 1, ..Moment::new(&c, "A second later", vec![c.head(&home, NOW - 5)]) };
    over.call("its time is over", ask(&brief), ENDED);
    over.call("over, and a purpose it never had", Ask { purpose: "task.write", ..ask(&brief) }, ENDED);
    let mut behind = Moment::new(&c, "The head covers the entry before the last", vec![before.clone()]);
    behind.call("let in since", ask(&late), "refused:revoked");
    behind.call("a member that is in", good.clone(), "ok");
    let mut both = Moment::new(&c, "Two heads of one home", vec![before, c.head(&home, NOW - 200)]);
    both.call("the further one counts", ask(&late), "ok");

    let mut moments = vec![fresh.done(), over.done(), behind.done(), both.done()];
    let far = |fields: Value, by: &Key| {
        let body = with(&body_json(&c.head(&home, NOW - 5)), fields);
        envelope(&body, by)
    };
    let seq = c.chain.envs.len();
    let heads = [
        ("No head", vec![], "unavailable"),
        ("A head as old as the library lets it be", vec![c.head(&home, NOW - 300)], "ok"),
        ("A head a second older", vec![c.head(&home, NOW - 301)], "unavailable"),
        ("A head a minute ahead", vec![c.head(&home, NOW + 60)], "ok"),
        ("A head further ahead", vec![c.head(&home, NOW + 61)], "unavailable"),
        ("A head by a member that is no home", vec![far(json!({"by": AGENT_K.id}), &AGENT_K)], "unavailable"),
        ("A head somebody else signed for the home", vec![far(json!({}), &AGENT_K)], "unavailable"),
        ("A head of another library", vec![far(json!({"account": "0".repeat(64)}), &home)], "unavailable"),
        ("A head over an entry nobody here has", vec![far(json!({"authority": {"seq": seq + 1, "digest": "0".repeat(64)}}), &home)], "unavailable"),
        ("A head over another entry in its place", vec![far(json!({"authority": {"seq": seq, "digest": "0".repeat(64)}}), &home)], "refused:fork"),
    ];
    for (why, heads, says) in heads {
        let mut m = Moment::new(&c, why, heads);
        m.call("a member that is in", good.clone(), says);
        moments.push(m.done());
    }
    write(out, "who-and-when", &c, moments);

    // An approver whose own grant has an end lets somebody in.
    let mut c = Case::new("A member let in by a key whose own time ends", RULE, &A);
    let home = c.home(&A, 10);
    let mut law = c.next(json!({"defaultLevel": "sensitive"}));
    law["grants"].as_array_mut().unwrap().push(json!({"id": "desk", "holder": key(&*K1), "acts": ["member.add", format!("{AUD}#task.read")],
        "passOn": true, "reach": "sensitive", "since": 0, "expires": T0_SECONDS + NOW}));
    c.amend_with(&law, vec![descriptor(&*K1, "Desk")], sg![A], 60);
    c.recorder = Some(home.clone());
    c.timed = vec![K1.id.clone()];
    let item = json!({"request": request(&c.id(), &AGENT_K, &AGENT_A, "agent", terms(NOW), "Agent", None), "terms": terms(NOW), "shares": []});
    let mut e = c.act("admit", "member.add", sg![K1], 120);
    e.fields["members"] = json!([item]);
    let env = c.sign(&e);
    c.receipts.push(c.receipt(&home, &env, 120));
    c.admitted(env, &AGENT_K);
    let moments = [(NOW - 1, "ok", "While it runs"), (NOW + 1, ENDED, "Once it is over")].map(|(now, says, why)| {
        let mut m = Moment { now, ..Moment::new(&c, why, vec![c.head(&home, NOW - 5)]) };
        m.call("who it let in", good.clone(), says);
        m.done()
    });
    write(out, "let-in-for-a-time", &c, moments.to_vec());
}

fn at_a_home(out: &mut Out) {
    const RULE: &str = "At a library's home a call is bound to its request: method, path and the digest of what is sent. A member reads there with colophon.home.read, and the history with colophon.history.read too. It writes with colophon.home.write, only under its own name and only in sections it may write or suggest in; a live value takes write, and a file takes any such section.";
    let mut c = Case::new("What a member may ask of a home", RULE, &A);
    let home = c.home(&A, 10);
    c.recorder = Some(home.clone());
    let added = json!({"namespaces": [{"namespace": NS, "kinds": [card()]}], "epochs": [epoch(&c, 1)]});
    let env = plain(&c, "namespace.add", added, sg![A], 20);
    c.accept(env);
    let mut who = vec![];
    for (at, access) in ["write", "propose", "read"].into_iter().enumerate() {
        let (k, agreement) = other(access);
        let terms = json!({"records": [{"namespace": NS, "access": access}], "expires": ts(200_000)});
        let seal = sealed(&c, NS, 1, &k.id, &agreement.point, epoch_key(1, false));
        let item = json!({"request": request(&c.id(), &k, &agreement, "agent", terms.clone(), "Agent", None), "terms": terms,
            "shares": [{"namespace": NS, "epoch": 1, "seals": {k.id.clone(): seal}}]});
        let mut e = c.act("admit", "member.add", sg![A], 30 + at as i64);
        e.fields["members"] = json!([item]);
        let env = c.sign(&e);
        c.admitted(env, &k);
        who.push(k);
    }
    let [writer, suggester, reader] = &who[..] else { unreachable!() };
    let base = format!("https://home.example/v1/accounts/{}", c.id());
    let mut m = Moment::new(&c, "A home of the library", vec![c.head(&home, NOW - 5)]);
    m.audiences = vec![base.clone()];
    m.homes = vec![base.clone()];
    let to = |k, purpose| Ask { audience: base.clone(), purpose, ..ask(k) };
    let (read, history, put) = ("colophon.home.read", "colophon.history.read", "colophon.home.write");
    let id = "0123456789abcdef".repeat(2);
    let clock = "000000000001";
    let op = |author: &str| format!("/records/ops/{author}/{NS}/{clock}-{id}.json");
    let get = |path| ("GET", path, "");
    m.asked("reads the records", to(reader, read), get("/records/"), "ok");
    m.asked("reads the history", to(reader, history), get("/authority"), "ok");
    m.asked("reads the history as records", to(reader, read), get("/authority"), "ok");
    m.asked("reads records as the history", to(reader, history), get("/records/"), SCOPE);
    m.asked("reads with the purpose of writing", to(writer, put), get("/records/"), SCOPE);
    m.asked("writes with the purpose of reading", to(writer, read), ("PUT", &op(&writer.id), "x"), SCOPE);
    m.asked("writes a record", to(writer, put), ("PUT", &op(&writer.id), "x"), "ok");
    m.asked("writes under another's name", to(writer, put), ("PUT", &op(&suggester.id), "x"), SCOPE);
    m.asked("writes in another section", to(writer, put), ("PUT", &op(&writer.id).replace(NS, "elsewhere"), "x"), SCOPE);
    m.asked("suggests", to(suggester, put), ("PUT", &op(&suggester.id), "x"), "ok");
    m.asked("writes where it only reads", to(reader, put), ("PUT", &op(&reader.id), "x"), SCOPE);
    let live = |author: &str| format!("/records/state/{author}/{NS}/{id}.json");
    m.asked("a live value", to(writer, put), ("PUT", &live(&writer.id), "x"), "ok");
    m.asked("a live value where it suggests", to(suggester, put), ("PUT", &live(&suggester.id), "x"), SCOPE);
    let blob = format!("/records/blobs/{}", sha(b"x"));
    m.asked("a file where it writes", to(writer, put), ("PUT", &blob, "x"), "ok");
    m.asked("a file where it suggests", to(suggester, put), ("PUT", &blob, "x"), "ok");
    m.asked("a file where it only reads", to(reader, put), ("PUT", &blob, "x"), SCOPE);
    let other_args = |method: &str, path: &str, body: &str| Ask { args: json!({"method": method, "path": path, "body": sha(body.as_bytes())}), ..to(writer, put) };
    m.asked("signed for other bytes", other_args("PUT", &op(&writer.id), "y"), ("PUT", &op(&writer.id), "x"), SCOPE);
    m.asked("signed for another path", other_args("PUT", &blob, "x"), ("PUT", &op(&writer.id), "x"), SCOPE);
    m.asked("signed for another method", other_args("POST", &op(&writer.id), "x"), ("PUT", &op(&writer.id), "x"), SCOPE);
    write(out, "at-a-home", &c, vec![m.done()]);
}
