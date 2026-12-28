//! The vault that every section's keys are sealed to: who replaces it and when, and what adds a way into it.

use super::epochs::{adds, check_in, epoch, epoch_in, epoch_to, library, made, plain, NS};
use super::*;

const NEW: &str = "Once a change of law no longer names a key that opens the vault, a `vault` entry puts a new vault in its place. The law permits its signers the act `vault`, and one of them may read alone or change the law alone. It holds the new vault's two keys, which nobody in the library has used, its ways in, one of them for a signer, and the old vault's key sealed to the new vault. Nothing else in the library's keyring changes.";
const WAYS: &str = "A `keyring` entry adds ways into the vault, for keys the library's law names. It repeats the library's keyring: what the first entry said, with the keys it was founded with, and with each key that `use`, `sensitive` or `amend` came to name, in the one role `approve`, for as long as the law names it anywhere. Of the ways in, every one that is there stays, though its label may change.";
const CLOSED: &str = "The marker of a library says which fields the entries of the known kinds have. One field more, anywhere in them, is malformed, and one missing too.";

const LATER: &str = "`access` that gives a member something this version has no word for is an entry of a later version, and stops a reader, if its signers may make it. By anyone else it is set aside, and the history goes on.";

fn next_vault() -> Value {
    json!({"signing": b64(&derived("v1/vault/next").point), "agreement": b64(&derived("v1/vault/next/agreement").point)})
}
/// A way in for this key alone.
fn way(k: &Key, label: &str) -> Value {
    with(&KEY_MATERIAL["slot"], json!({"controllers": [k.id], "label": label}))
}
/// The old vault's key, sealed to the new one: no reader can tell what is in it.
fn previous() -> Value {
    json!({"enc": b64(&derived("v1/vault/previous").point), "ciphertext": b64(&[7; 48])})
}
fn replaces(slots: Value) -> Value {
    json!({"vault": next_vault(), "slots": slots, "previousVault": previous()})
}
/// The first owner, whose key opens the vault, is out of the law. B holds every level.
fn founder_out(title: &'static str, rule: &'static str) -> Case {
    let mut c = library(title, rule);
    made(&mut c, "namespace.add", sg![A], 120);
    let mut l = c.next(json!({"use": key(&*B), "sensitive": key(&*B), "amend": key(&*B)}));
    l["grants"] = json!([with(&grant("maker", key(&*K1), &["rekey", "vault"]), json!({"reach": "sensitive"}))]);
    c.amend(&l, sg![A, B], 130);
    c
}
/// The keyring as the first entry has it, with other keys and ways in.
fn ring(c: &Case, more: &[Value], slots: Value) -> Value {
    let mut ring = body_json(&c.chain.envs[0])["keyring"].clone();
    let mut keys = ring["controllers"].as_array().unwrap().clone();
    keys.extend(more.iter().cloned());
    ring["controllers"] = json!(sorted_ctrls(keys));
    ring["slots"] = slots;
    ring
}
fn approves(k: &dyn Signer, label: &str) -> Value {
    ctrl(k, &["approve"], Some(label), json!({}))
}

pub fn cases(out: &mut Out) {
    replaced(out);
    by_two(out);
    ways_in(out);
    fields_nobody_has(out);
    newer_access(out);
}

fn replaced(out: &mut Out) {
    let mut c = founder_out("A new vault, once a key that opens the old one is out", NEW);
    let good = replaces(json!([way(&B, "New")]));
    let edit = |at: &str, value: Value| {
        let mut body = good.clone();
        *body.pointer_mut(at).unwrap() = value;
        body
    };
    let old = KEY_MATERIAL["vault"].clone();
    for (fields, signer, code) in [
        // Who: a key that may do it and may not read, one that is out, one the law gives no such act.
        (replaces(json!([way(&B, "New")])), &*K1, "badSignature"),
        (good.clone(), &*A, "badSignature"),
        // What: the vault that is there, whole or half, or a key of someone else.
        (edit("/vault", old.clone()), &*B, "malformed"),
        (edit("/vault/signing", old["signing"].clone()), &*B, "malformed"),
        (edit("/vault/agreement", old["agreement"].clone()), &*B, "malformed"),
        (edit("/vault/agreement", next_vault()["signing"].clone()), &*B, "malformed"),
        (edit("/vault/agreement", B.descriptor()["agreement"].clone()), &*B, "malformed"),
        // The ways in: none, none for its signer, one for a key that is out, one for a key that decides nothing.
        (edit("/slots", json!([])), &*B, "malformed"),
        (edit("/slots", json!([way(&A, "Old")])), &*B, "malformed"),
        (edit("/slots", json!([way(&B, "New"), way(&A, "Old")])), &*B, "malformed"),
        (edit("/slots", json!([way(&B, "New"), way(&K1, "Maker")])), &*B, "malformed"),
        (edit("/previousVault/ciphertext", json!(b64(&[7; 47]))), &*B, "malformed"),
        (edit("/previousVault/enc", json!(b64(&[4; 65]))), &*B, "malformed"),
    ] {
        c.refuse(plain(&c, "vault", fields, &[signer as &dyn Signer], 140), code);
    }
    let env = plain(&c, "vault", good.clone(), sg![B], 140);
    c.accept(env);
    // Section keys are made again, and a new section's first key is sealed to the new vault.
    made(&mut c, "rekey", sg![B], 150);
    c.refuse(plain(&c, "namespace.add", adds(epoch_in(&c, "other", 1)), sg![B], 160), "malformed");
    let env = plain(&c, "namespace.add", adds(epoch_to(&c, "other", 1, &next_vault())), sg![B], 160);
    c.accept(env);
    let name = check_in(&c, "other", 1);
    c.epochs.insert("other".into(), vec![name]);
    // No key that opens the new vault is out, so it stays.
    let another = json!({"signing": b64(&derived("v1/vault/third").point), "agreement": b64(&derived("v1/vault/third/agreement").point)});
    c.refuse(plain(&c, "vault", with(&good, json!({"vault": another})), sg![B], 170), "malformed");
    c.write(out, "vault-replaced");

    let mut c = library("A vault stays while every key that opens it is in the law", NEW);
    made(&mut c, "namespace.add", sg![A], 120);
    c.refuse(plain(&c, "vault", replaces(json!([way(&A, "New")])), sg![A, B], 130), "malformed");
    c.write(out, "vault-stays");
}

fn by_two(out: &mut Out) {
    let mut c = library("Where the law asks two owners, both sign the new vault", NEW);
    made(&mut c, "namespace.add", sg![A], 120);
    let l = c.next(json!({"use": key(&*B), "sensitive": key(&*B), "amend": at_least(2, &[key(&*B), key(&*K1)]), "grants": []}));
    c.amend(&l, sg![A, B], 130);
    let good = replaces(json!([way(&B, "New")]));
    c.refuse(plain(&c, "vault", good.clone(), sg![B], 140), "badSignature");
    let mut forged = plain(&c, "vault", good.clone(), sg![B, K1], 140);
    forged["cosignatures"][0]["signature"] = forged["signature"].clone();
    c.refuse(forged, "badSignature");
    c.refuse(plain(&c, "vault", good.clone(), sg![B, A], 140), "badSignature");
    c.refuse(plain(&c, "vault", good.clone(), sg![B, B], 140), "malformed");
    let env = plain(&c, "vault", good, sg![K1, B], 140);
    c.accept(env);
    made(&mut c, "rekey", sg![B], 150);
    c.write(out, "vault-by-two");
}

fn ways_in(out: &mut Out) {
    let mut c = library("A key the law brought in gets its own way into the vault", WAYS);
    let b = approves(&*B, "Owner");
    let first = with(&KEY_MATERIAL["slot"], json!({"controllers": [A.id]}));
    let good = ring(&c, std::slice::from_ref(&b), json!([first, way(&B, "Second owner")]));
    let edit = |at: &str, value: Value| {
        let mut ring = good.clone();
        *ring.pointer_mut(at).unwrap() = value;
        ring
    };
    let at_b = good["controllers"].as_array().unwrap().iter().position(|k| cid(k) == B.id).unwrap();
    let wrong: [(Value, &[&dyn Signer], &'static str); 12] = [
        (good.clone(), sg![K1], "badSignature"),
        (good.clone(), sg![A], "badSignature"),
        (edit("/slots", json!([way(&B, "Second owner")])), sg![A, B], "malformed"),
        (edit("/slots/0/sealed/ciphertext", json!(b64(&[1; 48]))), sg![A, B], "malformed"),
        (edit("/slots", json!([first, way(&K1, "Maker")])), sg![A, B], "malformed"),
        (edit("/policy/callWindow", json!(60)), sg![A, B], "malformed"),
        (edit("/vault", next_vault()), sg![A, B], "malformed"),
        (edit(&format!("/controllers/{at_b}/roles"), json!(["control"])), sg![A, B], "malformed"),
        (edit(&format!("/controllers/{at_b}/label"), json!("Another name")), sg![A, B], "malformed"),
        (self::ring(&c, &[], json!([first])), sg![A, B], "malformed"),
        (self::ring(&c, &[b.clone(), approves(&*K1, "Maker")], json!([first])), sg![A, B], "malformed"),
        (with(&good, json!({"threshold": 2})), sg![A, B], "malformed"),
    ];
    for (ring, signers, code) in wrong {
        c.refuse(plain(&c, "keyring", json!({"keyring": ring}), signers, 119), code);
    }
    let env = plain(&c, "keyring", json!({"keyring": good}), sg![A, B], 120);
    c.accept(env);
    // One that repeats it all changes nothing, and is an entry as any.
    let env = plain(&c, "keyring", json!({"keyring": good}), sg![A, B], 125);
    c.accept(env);
    // A label may change, and nothing else of a way that is there.
    let renamed = ring(&c, std::slice::from_ref(&b), json!([way(&B, "Laptop"), first]));
    let env = plain(&c, "keyring", json!({"keyring": renamed}), sg![A, B], 130);
    c.accept(env);
    // The founding key stays in the keyring when the law drops it, and its way in goes.
    let l = c.next(json!({"use": key(&*B), "sensitive": key(&*B), "amend": key(&*B), "grants": []}));
    c.amend(&l, sg![A, B], 140);
    c.refuse(plain(&c, "keyring", json!({"keyring": ring(&c, std::slice::from_ref(&b), json!([way(&B, "Laptop"), first]))}), sg![B], 149), "malformed");
    let mut more = way(&B, "Again");
    more["sealed"] = previous();
    let env = plain(&c, "keyring", json!({"keyring": ring(&c, std::slice::from_ref(&b), json!([way(&B, "Laptop"), more]))}), sg![B], 150);
    c.accept(env);
    let env = plain(&c, "vault", replaces(json!([way(&B, "New")])), sg![B], 160);
    c.accept(env);
    // The keyring to repeat has the new vault from here on.
    let mut now = ring(&c, std::slice::from_ref(&b), json!([way(&B, "New")]));
    c.refuse(plain(&c, "keyring", json!({"keyring": now}), sg![B], 170), "malformed");
    now["vault"] = next_vault();
    let env = plain(&c, "keyring", json!({"keyring": now}), sg![B], 170);
    c.accept(env);
    c.write(out, "keyring-ways-in");

    let mut c = Case::new("As many ways in as the format lists, and no more", WAYS, &A);
    let slots = |n: usize| -> Value {
        let more = (1..n).map(|i| {
            let mut slot = way(&A, &format!("Way {i}"));
            slot["sealed"]["ciphertext"] = json!(b64(&[sha_raw(i.to_string().as_bytes()), vec![1; 16]].concat()));
            slot
        });
        std::iter::once(with(&KEY_MATERIAL["slot"], json!({"controllers": [A.id]}))).chain(more).collect()
    };
    c.refuse(plain(&c, "keyring", json!({"keyring": ring(&c, &[], slots(257))}), sg![A], 60), "malformed");
    let env = plain(&c, "keyring", json!({"keyring": ring(&c, &[], slots(256))}), sg![A], 60);
    c.accept(env);
    c.write(out, "keyring-most-ways-in");
}

/// Every kind of entry but the first and those of the law, whole, and then with a field more and with each field left out.
fn fields_nobody_has(out: &mut Out) {
    let listed = crate::format()["entries"]["fields"].clone();
    let kinds: Vec<String> = listed.as_object().unwrap().keys().cloned().collect();
    for kind in kinds {
        let mut c = founder_out("The fields of an entry that is not of the law", CLOSED);
        let env = super::epochs::lets_in_by(&c, json!([]), sg![B], 140);
        c.admitted(env, &AGENT_K);
        if !["vault", "keyring"].contains(&kind.as_str()) {
            let env = plain(&c, "vault", replaces(json!([way(&B, "New")])), sg![B], 150);
            c.accept(env);
        }
        let good = match kind.as_str() {
            "vault" => replaces(json!([way(&B, "New")])),
            "keyring" => json!({"keyring": ring(&c, &[approves(&*B, "Owner")], json!([way(&B, "New")]))}),
            "rekey" => json!({"epochs": [epoch(&c, 2)]}),
            "namespace.add" => adds(epoch_to(&c, "other", 1, &next_vault())),
            "renew" => json!({"member": AGENT_K.id, "shares": [super::epochs::share(&c, 1, false)]}),
            "endSessions" => json!({"member": AGENT_K.id}),
            "library.combined" => json!({"into": "4".repeat(64), "address": "https://home.example/v1/accounts/other", "at": ts(170)}),
            "kind.update" => {
                let kinds = json!({"namespace": "cards", "kinds": [card(1)]});
                let first = epoch_to(&c, "cards", 1, &next_vault());
                let env = plain(&c, "namespace.add", json!({"namespaces": [kinds], "epochs": [first]}), sg![B], 160);
                c.accept(env);
                let name = check_in(&c, "cards", 1);
                c.epochs.insert("cards".into(), vec![name]);
                json!({"namespace": "cards", "document": card(2)})
            }
            other => panic!("no whole {other} to try"),
        };
        let names = |of: &str| -> Vec<String> {
            listed[&kind][of].as_array().unwrap().iter().map(|f| f.as_str().unwrap().to_owned()).collect()
        };
        let given: BTreeSet<String> = good.as_object().unwrap().keys().cloned().collect();
        assert_eq!(given, names("required").into_iter().collect(), "{kind}");
        for field in names("required") {
            let mut less = good.clone();
            less.as_object_mut().unwrap().remove(&field);
            c.refuse(plain(&c, &kind, less, sg![B], 170), "malformed");
        }
        // One more beside them, and in every object the entry holds itself.
        let mut places = vec![String::new()];
        inside(&good, "", &mut places);
        for at in places {
            let mut more = good.clone();
            let within = if at.is_empty() { &mut more } else { more.pointer_mut(&at).unwrap() };
            within["note"] = json!("more");
            c.refuse(plain(&c, &kind, more, sg![B], 170), "malformed");
        }
        let env = plain(&c, &kind, good, sg![B], 170);
        c.accept(env);
        match kind.as_str() {
            "rekey" => {
                let name = check_in(&c, NS, 2);
                c.epochs.get_mut(NS).unwrap().push(name);
            }
            "namespace.add" => {
                let name = check_in(&c, "other", 1);
                c.epochs.insert("other".into(), vec![name]);
            }
            _ => {}
        }
        c.write(out, &format!("fields-{}", kind.replace('.', "-")));
    }
}
/// Where the objects are whose fields the format fixes. `seals` has the keys it is sealed to as its fields.
fn inside(value: &Value, at: &str, out: &mut Vec<String>) {
    match value {
        Value::Object(fields) => {
            for (name, v) in fields {
                let here = format!("{at}/{name}");
                if v.is_object() && name != "seals" {
                    out.push(here.clone());
                }
                inside(v, &here, out);
            }
        }
        Value::Array(items) => {
            for (i, v) in items.iter().enumerate() {
                let here = format!("{at}/{i}");
                if v.is_object() {
                    out.push(here.clone());
                }
                inside(v, &here, out);
            }
        }
        _ => {}
    }
}

/// More access in words of a later version stops a reader only where its signers may give access.
fn newer_access(out: &mut Out) {
    let newer = |c: &mut Case| {
        let env = super::epochs::lets_in(c, json!([]), 130);
        c.admitted(env, &AGENT_K);
        json!([{"member": AGENT_K.id, "records": [{"namespace": NS, "access": "own"}], "shares": []}])
    };
    let mut c = library("More access in a word nobody knows, by who may not give any", LATER);
    made(&mut c, "namespace.add", sg![A], 120);
    let given = newer(&mut c);
    let mut admit = c.act("admit", "member.access", sg![K1], 140);
    admit.fields["access"] = given.clone();
    let env = c.sign(&admit);
    c.refuse(env, "badSignature");
    let law = c.next(json!({}));
    let mut amend = c.change("amend", &law, sg![A], 140);
    amend.fields["access"] = given.clone();
    let env = c.sign(&amend);
    c.refuse(env, "badSignature");
    // What is wrong in this version's own words comes first, whoever signs.
    let mut admit = c.act("admit", "member.access", sg![A], 141);
    admit.fields["access"] = given.clone();
    admit.fields["access"].as_array_mut().unwrap().push(json!({"member": AGENT_K.id, "shares": []}));
    let env = c.sign(&admit);
    c.refuse(env, "malformed");
    made(&mut c, "rekey", sg![A], 150);
    c.write(out, "access-later-by-who-may-not");

    let mut c = library("More access in a word nobody knows, by who may give it", LATER);
    made(&mut c, "namespace.add", sg![A], 120);
    let given = newer(&mut c);
    let mut admit = c.act("admit", "member.access", sg![A], 140);
    admit.fields["access"] = given;
    let env = c.sign(&admit);
    c.stops = Some((env, "newerFormat"));
    c.write(out, "access-later");
}
/// A kind of record in one of its versions.
fn card(version: u64) -> Value {
    json!({"name": "card", "version": version, "merge": "fields", "required": ["title"], "maxBytes": 4096,
           "fields": {"title": {"type": "string", "max": 200}}})
}
