//! The keys that seal records: who makes an epoch, what names its key, and what a share holds.

use super::*;
use colophon_core::crypto::Entropy;
use colophon_core::hpke::SealedKey;

pub(super) const NS: &str = "notes";
const MAKES: &str = "An epoch is made by signers the law permits the entry's act, one of whom may read alone or change the law alone, even where such a change must wait: whoever makes a key knows it, so two who read only together make none. It names its key by check: SHA-256 in lowercase hex over colophon/epoch-check/1, the library ID, the namespace and the epoch's number, a newline after each, and then the 32 bytes of the key. A share made later has no check.";
const SHARES: &str = "A renew without expires seals more epochs to a member, at most one share of each. Its signers need the act renew or rekey, one of them may read alone, and the law lets the member read what is sealed to it. A member keeps every share it was sent, and uses the first that opens to the key the epoch's check names.";

fn seed(label: &str) -> [u8; 32] {
    sha_raw(label.as_bytes()).try_into().unwrap()
}
/// The key of an epoch of these libraries. `other` is a key that is not the epoch's.
pub(super) fn epoch_key(epoch: u64, other: bool) -> [u8; 32] {
    seed(&format!("v1/epoch/{epoch}/{other}"))
}
pub(super) fn check(c: &Case, epoch: u64) -> String {
    check_in(c, NS, epoch)
}
pub(super) fn check_in(c: &Case, ns: &str, epoch: u64) -> String {
    let mut over = format!("colophon/epoch-check/1\n{}\n{ns}\n{epoch}\n", c.id()).into_bytes();
    over.extend(epoch_key(epoch, false));
    sha(&over)
}
pub(super) fn sealed(c: &Case, ns: &str, epoch: u64, to: &str, agreement: &[u8], key: [u8; 32]) -> Value {
    let info = format!("colophon/epoch/3\n{}\n{ns}\n{epoch}\n{to}", &c.id()[..32]);
    let mut entropy = Entropy::new(seed(&format!("v1/seal/{to}/{epoch}/{}", hex(&key))));
    let s = SealedKey::seal(agreement, &key, info.as_bytes(), &mut entropy).unwrap();
    json!({"enc": b64(&s.enc), "ciphertext": b64(&s.ciphertext)})
}
/// A share for the agent, of the epoch's own key or of another.
pub(super) fn share(c: &Case, epoch: u64, other: bool) -> Value {
    let seal = sealed(c, NS, epoch, &AGENT_K.id, &AGENT_A.point, epoch_key(epoch, other));
    json!({"namespace": NS, "epoch": epoch, "seals": {AGENT_K.id.clone(): seal}})
}
/// The epoch as the entry that makes it has it: sealed to the vault, and to nobody else.
pub(super) fn epoch(c: &Case, number: u64) -> Value {
    epoch_in(c, NS, number)
}
pub(super) fn epoch_in(c: &Case, ns: &str, number: u64) -> Value {
    epoch_to(c, ns, number, &KEY_MATERIAL["vault"])
}
/// The same, sealed to this vault.
pub(super) fn epoch_to(c: &Case, ns: &str, number: u64, vault: &Value) -> Value {
    let id = key_id(&unb64(vault["signing"].as_str().unwrap()));
    let seal = sealed(c, ns, number, &id, &unb64(vault["agreement"].as_str().unwrap()), epoch_key(number, false));
    json!({"namespace": ns, "epoch": number, "seals": {id: seal}, "check": check_in(c, ns, number)})
}
/// An entry of another kind than `law`: its signers sign the whole of it, and nothing else.
pub(super) fn plain(c: &Case, kind: &str, fields: Value, signers: &[&dyn Signer], at: i64) -> Value {
    let mut body = with(&c.header(&signers[0].id(), at), fields);
    body["kind"] = json!(kind);
    body.as_object_mut().unwrap().remove("revision");
    c.seal(&body, signers, PLAIN)
}
pub(super) fn adds(epoch: Value) -> Value {
    json!({"namespaces": [{"namespace": epoch["namespace"], "kinds": []}], "epochs": [epoch]})
}
pub(super) fn reads(c: &mut Case, epoch: u64, opens: bool) {
    c.readers.push(json!({"member": AGENT_K.id, "agreement": b64(&AGENT_A.scalar),
                          "namespace": NS, "epoch": epoch, "opens": opens}));
}

/// Two owners change the law together; each alone reads, makes keys and lets members in. K1 may
/// make keys and may not read.
pub(super) fn library(title: &'static str, rule: &'static str) -> Case {
    let mut c = Case::new(title, rule, &A);
    let (a, b) = (key(&*A), key(&*B));
    let either = at_least(1, &[a.clone(), b.clone()]);
    let mut l = c.next(json!({
        "use": either, "sensitive": either, "amend": at_least(2, &[a, b]), "defaultLevel": "amend",
    }));
    l["levels"]["renew"] = json!("amend");
    l["levels"]["namespace.add"] = json!("sensitive");
    l["grants"].as_array_mut().unwrap().push(with(
        &grant("maker", key(&*K1), &["rekey", "namespace.add"]),
        json!({"reach": "sensitive"}),
    ));
    c.amend_with(&l, vec![descriptor(&*B, "Owner"), descriptor(&*K1, "Maker")], sg![A], 60);
    c
}
pub(super) fn made(c: &mut Case, kind: &str, signers: &[&dyn Signer], at: i64) {
    let number = c.epochs.get(NS).map_or(1, |e| e.len() as u64 + 1);
    let made = epoch(c, number);
    let fields = if number == 1 { adds(made) } else { json!({"epochs": [made]}) };
    let env = plain(c, kind, fields, signers, at);
    c.accept(env);
    let name = check(c, number);
    c.epochs.entry(NS.into()).or_default().push(name);
}
/// The agent comes in with these shares.
pub(super) fn lets_in(c: &Case, shares: Value, at: i64) -> Value {
    lets_in_by(c, shares, sg![A], at)
}
pub(super) fn lets_in_by(c: &Case, shares: Value, signers: &[&dyn Signer], at: i64) -> Value {
    let terms = json!({"records": [{"namespace": NS, "access": "read"}]});
    let item = json!({"request": request(&c.id(), &AGENT_K, &AGENT_A, "agent", terms.clone(), "Agent", None),
                      "terms": terms, "shares": shares});
    let mut e = c.act("admit", "member.add", signers, at);
    e.fields["members"] = json!([item]);
    c.sign(&e)
}
/// The agent is sent its share of an epoch later.
pub(super) fn sends(c: &Case, epoch: u64, at: i64) -> Value {
    plain(c, "renew", json!({"member": AGENT_K.id, "shares": [share(c, epoch, false)]}), sg![A, B], at)
}

pub fn cases(out: &mut Out) {
    makers(out);
    after_the_vault(out);
    shares(out);
}

fn makers(out: &mut Out) {
    let mut c = library("An epoch names its key", MAKES);
    made(&mut c, "namespace.add", sg![A], 120);
    made(&mut c, "rekey", sg![B], 130);
    c.write(out, "epoch");

    // What is set aside, instead of the good entry.
    let without = |mut e: Value| {
        e.as_object_mut().unwrap().remove("check");
        e
    };
    type Change<'a> = &'a dyn Fn(Value) -> Value;
    type Wrong<'a> = (&'a str, &'static str, Change<'a>, &'static str);
    let edits: [Wrong; 7] = [
        ("epoch-unnamed", "An epoch without its check", &without, "malformed"),
        ("epoch-named-badly", "A check is 64 lowercase hex digits",
            &|e| { let upper = json!(fstr_of(&e, "check").to_uppercase()); with(&e, json!({"check": upper})) }, "malformed"),
        ("epoch-skipped", "Epochs follow each other", &|e| with(&e, json!({"epoch": 3})), "malformed"),
        ("epoch-repeated", "An epoch is made once", &|e| with(&e, json!({"epoch": 1})), "malformed"),
        ("epoch-elsewhere", "An epoch of a namespace nobody added", &|e| with(&e, json!({"namespace": "other"})), "malformed"),
        ("epoch-with-more", "An epoch has its four fields", &|e| with(&e, json!({"note": "more"})), "malformed"),
        ("epoch-badly-sealed", "Every seal of an epoch can be read", &|e| {
            let id = e["seals"].as_object().unwrap().keys().next().unwrap().clone();
            let short = with(&e["seals"][&id], json!({"ciphertext": b64(&[0; 47])}));
            with(&e, json!({"seals": {id: short}}))
        }, "malformed"),
    ];
    for (name, title, edit, code) in edits {
        let mut c = library(title, MAKES);
        made(&mut c, "namespace.add", sg![A], 120);
        let env = plain(&c, "rekey", json!({"epochs": [edit(epoch(&c, 2))]}), sg![A], 130);
        c.refuse(env, code);
        c.write(out, name);
    }
    let mut c = library("An entry of another kind is closed too, and proves no addition", MAKES);
    made(&mut c, "namespace.add", sg![A], 120);
    let more = json!({"epochs": [epoch(&c, 2)], "note": "more"});
    let env = plain(&c, "rekey", more, sg![A], 130);
    c.refuse(env, "malformed");
    let mut env = plain(&c, "rekey", json!({"epochs": [epoch(&c, 2)]}), sg![A], 130);
    env["additions"] = json!([B.sig_item(&unb64(env["body"].as_str().unwrap()), None, PLAIN)]);
    c.refuse(env, "malformed");
    made(&mut c, "rekey", sg![A], 130);
    c.write(out, "epoch-closed");

    let mut c = library("The first epoch names its key too", MAKES);
    let env = plain(&c, "namespace.add", adds(without(epoch(&c, 1))), sg![A], 120);
    c.refuse(env, "malformed");
    c.write(out, "epoch-first-unnamed");

    for (name, title, kind) in [
        ("epoch-by-a-non-reader", "Who may not read makes no key", "rekey"),
        ("epoch-first-by-a-non-reader", "Who may not read makes no first key", "namespace.add"),
    ] {
        let mut c = library(title, MAKES);
        let number = if kind == "rekey" {
            made(&mut c, "namespace.add", sg![A], 120);
            2
        } else {
            1
        };
        let made = epoch(&c, number);
        let fields = if number == 1 { adds(made) } else { json!({"epochs": [made]}) };
        let env = plain(&c, kind, fields, sg![K1], 130);
        c.refuse(env, "badSignature");
        c.write(out, name);
    }

    // The first epoch was made while each owner read alone.
    let mut c = library("Two who read only together make no key", MAKES);
    made(&mut c, "namespace.add", sg![A], 120);
    let mut l = c.law.clone();
    l["levels"]["read"] = json!("sensitive");
    l["sensitive"] = at_least(2, &[key(&*A), key(&*B)]);
    c.amend(&l, sg![A, B], 130);
    c.answer(sg![A, B], "rekey", 140, true);
    c.answer(sg![A, B], "read", 140, true);
    c.answer(sg![A], "read", 140, false);
    let env = plain(
        &c,
        "rekey",
        json!({"epochs": [epoch(&c, 2)]}),
        sg![A, B],
        140,
    );
    c.refuse(env, "badSignature");
    c.write(out, "epoch-by-two-who-read-together");

    let mut c = library(
        "Who alone changes the law makes keys, though a change must wait",
        MAKES,
    );
    // Changes wait only where a home records them.
    let mut own = c.law.clone();
    own["amend"] = key(&*A);
    c.amend(&own, sg![A, B], 100);
    c.home(&A, 105);
    let mut l = c.law.clone();
    l["levels"]["read"] = json!("amend");
    l["amendDelay"] = json!(100);
    c.amend(&l, sg![A], 110);
    made(&mut c, "namespace.add", sg![A], 120);
    made(&mut c, "rekey", sg![A], 130);
    c.write(out, "epoch-by-who-changes-the-law");
}

/// The library's first key opens its vault. Out of the law, it would open what comes next too.
fn after_the_vault(out: &mut Out) {
    let mut c = library(
        "No new epoch while a key that is out can open the vault",
        "Once a key that opens the vault is named nowhere in the library's law, no epoch is made and no namespace is added until the library has a new vault. A key that the law still names anywhere, if only to veto, leaves the vault as it was.",
    );
    made(&mut c, "namespace.add", sg![A], 120);
    let mut l = c.next(json!({"use": key(&*B), "sensitive": key(&*B), "amend": key(&*B), "veto": key(&*A)}));
    l["grants"].as_array_mut().unwrap().retain(|g| g["id"] == "maker");
    c.amend(&l, sg![A, B], 130);
    made(&mut c, "rekey", sg![B], 140);
    l["veto"] = json!("nobody");
    c.amend(&l, sg![B], 150);
    c.answer(sg![B], "rekey", 160, true);
    c.refuse(plain(&c, "rekey", json!({"epochs": [epoch(&c, 3)]}), sg![B], 160), "malformed");
    c.refuse(plain(&c, "namespace.add", adds(epoch_in(&c, "other", 1)), sg![B], 160), "malformed");
    c.write(out, "epoch-after-the-vault-key-is-out");
}

fn shares(out: &mut Out) {
    // The agent is in, and was sent another key as the first epoch's.
    let setup = |title| {
        let mut c = library(title, SHARES);
        made(&mut c, "namespace.add", sg![A], 120);
        for (shares, code) in [
            (json!([with(&share(&c, 1, false), json!({"check": check(&c, 1)}))]), "malformed"),
            (json!([share(&c, 1, false), share(&c, 2, false)]), "malformed"),
        ] {
            let env = lets_in(&c, shares, 130);
            c.refuse(env, code);
        }
        let env = lets_in(&c, json!([share(&c, 1, true)]), 130);
        c.admitted(env, &AGENT_K);
        made(&mut c, "rekey", sg![A], 140);
        c
    };
    let renew = |shares: Value| json!({"member": AGENT_K.id, "shares": shares});

    let mut c = setup("A share of another key is not used");
    reads(&mut c, 1, false);
    reads(&mut c, 2, false);
    c.write(out, "share-of-another-key");

    shares_the_law_forbids(out, setup("Shares go from who may read alone to who may read"));

    let mut c = library(
        "A member is let in before it is sent every epoch",
        "Whoever lets a member in may leave out epochs it may read, as when a long history does not fit in the entry. A later entry sends them.",
    );
    made(&mut c, "namespace.add", sg![A], 120);
    made(&mut c, "rekey", sg![A], 125);
    let env = lets_in(&c, json!([share(&c, 2, false)]), 130);
    c.admitted(env, &AGENT_K);
    let env = plain(&c, "renew", renew(json!([share(&c, 1, false)])), sg![A], 140);
    c.accept(env);
    reads(&mut c, 1, true);
    reads(&mut c, 2, true);
    c.write(out, "share-the-rest-later");

    let mut c = setup("A later share puts a wrong one right");
    let env = plain(&c, "renew", renew(json!([share(&c, 1, false), share(&c, 2, false)])), sg![B], 150);
    c.accept(env);
    // And a wrong one sent later takes nothing away.
    let env = plain(&c, "renew", renew(json!([share(&c, 2, true)])), sg![A], 160);
    c.accept(env);
    reads(&mut c, 1, true);
    reads(&mut c, 2, true);
    c.write(out, "share-again");

    // K2 may read, and may renew as well as make epochs. It did not let the agent in.
    let mut c = setup("Shares come from who may renew or rekey, or both");
    let mut l = c.law.clone();
    l["levels"]["renew"] = json!("sensitive");
    l["grants"].as_array_mut().unwrap().push(with(
        &grant("sharer", key(&*K2), &["renew", "rekey", "read"]),
        json!({"reach": "sensitive"}),
    ));
    c.amend_with(&l, vec![descriptor(&*K2, "Sharer")], sg![A, B], 150);
    let env = plain(&c, "renew", renew(json!([share(&c, 1, false)])), sg![K2], 160);
    c.accept(env);
    reads(&mut c, 1, true);
    reads(&mut c, 2, false);
    c.write(out, "share-by-who-renews-and-rekeys");

    type Edit<'a> = &'a dyn Fn(&Case) -> Value;
    type Refused<'a> = (&'a str, &'static str, Edit<'a>, &'a [&'a dyn Signer], &'static str);
    let refused: [Refused; 6] = [
        ("share-by-a-non-reader", "Who may not read shares no key",
            &|c| json!([share(c, 1, false)]), sg![K1], "badSignature"),
        ("share-none", "A renew without expires carries shares", &|_| json!([]), sg![A], "malformed"),
        ("share-twice", "One share of an epoch in an entry",
            &|c| json!([share(c, 1, false), share(c, 1, true)]), sg![A], "malformed"),
        ("share-named", "Only the entry that makes an epoch has its check",
            &|c| json!([with(&share(c, 1, false), json!({"check": check(c, 1)}))]), sg![A], "malformed"),
        ("share-of-no-epoch", "A share is of an epoch that was made",
            &|c| json!([share(c, 3, false)]), sg![A], "malformed"),
        ("share-to-another", "A share is sealed to its member alone",
            &|c| {
                let seals = json!({K2.id.clone(): share(c, 1, false)["seals"][&AGENT_K.id]});
                json!([with(&share(c, 1, false), json!({"seals": seals}))])
            }, sg![A], "malformed"),
    ];
    for (name, title, edit, signers, code) in refused {
        let mut c = setup(title);
        let env = plain(&c, "renew", renew(edit(&c)), signers, 150);
        c.refuse(env, code);
        c.write(out, name);
    }

    let mut c = setup("A later end is given by a change of law");
    for shares in [json!([]), json!([share(&c, 1, false)])] {
        let env = plain(&c, "renew", with(&renew(shares), json!({"expires": ts(9_000)})), sg![A], 150);
        c.refuse(env, "malformed");
    }
    c.write(out, "renew-with-an-end");
}

/// Two owners read only together now, and the agent's own grant holds it to another namespace.
fn shares_the_law_forbids(out: &mut Out, mut c: Case) {
    let mut l = c.law.clone();
    l["levels"]["renew"] = json!("sensitive");
    for g in l["grants"].as_array_mut().unwrap() {
        if g["id"] == AGENT_K.id {
            g["acts"] = json!(["member", "other.read"]);
        }
    }
    c.amend(&l, sg![A, B], 150);
    let renews = |c: &Case, signers: &[&dyn Signer], at| {
        plain(c, "renew", json!({"member": AGENT_K.id, "shares": [share(c, 1, false)]}), signers, at)
    };
    let env = renews(&c, sg![A], 160);
    c.refuse(env, "malformed");
    // The name of an act needs no escape.
    for g in l["grants"].as_array_mut().unwrap() {
        if g["id"] == AGENT_K.id {
            g["acts"] = json!(["member", "\n.read"]);
        }
    }
    c.refuse(c.sign(&c.change("amend", &l, sg![A, B], 163)), "malformed");
    // Only the name of a namespace before .read says what of the library a member may read.
    for g in l["grants"].as_array_mut().unwrap() {
        if g["id"] == AGENT_K.id {
            g["acts"] = json!(["member", "https://a.example#task.read", "a..b.write"]);
        }
    }
    c.amend(&l, sg![A, B], 164);
    let env = renews(&c, sg![A], 165);
    c.accept(env);
    for g in l["grants"].as_array_mut().unwrap() {
        if g["id"] == AGENT_K.id {
            g["acts"] = json!(["member"]);
        }
    }
    l["levels"]["read"] = json!("sensitive");
    l["sensitive"] = at_least(2, &[key(&*A), key(&*B)]);
    c.amend(&l, sg![A, B], 170);
    c.answer(sg![A, B], "renew", 180, true);
    let env = renews(&c, sg![A, B], 180);
    c.refuse(env, "badSignature");
    c.write(out, "share-the-law-forbids");
}

pub(super) fn fstr_of(v: &Value, field: &str) -> String {
    v[field].as_str().unwrap().to_owned()
}
