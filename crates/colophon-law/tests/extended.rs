//! The second part of the Lean model's conformance: joint acts, leaving, letting in, encryption,
//! signatures, new keys and sessions, first with the model's own stand-in for signatures
//! (`extended.jsonl`), then with real P-256 ones (`signed.json`).

use std::collections::{BTreeMap, BTreeSet};

use colophon_law::admission::{admitted_may, may_let_in, permits_outside, Admission, OutsideToken};
use colophon_law::evidence::law_digest;
use colophon_law::file::{
    open_law, parse_accounts, parse_json, parse_law, read_law, resolve_texts, Reading,
};
use colophon_law::leaving::{may_leave, permits_joint, settled, Departure};
use colophon_law::model::{permits, permits_at, Law, Proposal, Signed, Statement, World};
use colophon_law::sealing::{can_read, readers, Shelf, ShelfStep};
use colophon_law::signed::{
    amend_now_proven, amend_proven, amend_signed, enact_proven, holds, new_keys_proven,
    permits_session, permits_signed, recover_proven, Envelope, Scheme, Session, Signable, P256,
};
use serde_json::{json, Value};

type Worlds = BTreeMap<String, World>;

fn worlds(j: &Value) -> Worlds {
    let read = |(name, accounts): (&String, &Value)| {
        (name.clone(), parse_accounts(accounts).expect("world reads"))
    };
    j.as_object().expect("worlds").iter().map(read).collect()
}

fn text(v: &Value) -> String {
    v.as_str().expect("text").to_owned()
}
fn num(v: &Value) -> u64 {
    v.as_u64().expect("number")
}
fn each<T>(v: &Value, item: impl Fn(&Value) -> T) -> Vec<T> {
    v.as_array().expect("list").iter().map(item).collect()
}
fn texts(v: &Value) -> Vec<String> {
    each(v, text)
}
fn left(v: &Value) -> Vec<Departure> {
    each(v, |d| Departure {
        account: text(&d["account"]),
        grant: text(&d["grant"]),
        since: num(&d["since"]),
    })
}
fn admission(m: &Value) -> Admission {
    Admission {
        target: text(&m["target"]),
        grant: text(&m["grant"]),
        since: num(&m["since"]),
        issuer: texts(&m["issuer"]),
        member: text(&m["member"]),
        acts: texts(&m["acts"]),
        issued: num(&m["issued"]),
        ends: num(&m["ends"]),
    }
}
fn proposal(p: &Value) -> Proposal {
    Proposal {
        target: text(&p["target"]),
        new_law: parse_law(&p["law"]).expect("law reads"),
        keys: texts(&p["keys"]),
        made_at: num(&p["madeAt"]),
        revision: num(&p["revision"]),
    }
}

/// `"$LAW"` in a generated statement stands for the digest of the law beside it.
fn with_digest(statement: &Value, law: Option<&Law>) -> Value {
    let mut s = statement.clone();
    if let (Some(law), "$LAW") = (law, s["amend"].as_str().unwrap_or_default()) {
        s["amend"] = json!(law_digest(law));
    }
    s
}
fn single(statement: &Value, law: Option<&Law>) -> Statement {
    match Signable::parse(&with_digest(statement, law)).expect("statement reads") {
        Signable::Single(s) => s,
        other => panic!("not an act or an amendment: {other:?}"),
    }
}

/// The model's own scheme: a signature says who made it, over what, and whether it is damaged.
struct Toy;
struct ToyEnvelope {
    claims: String,
    signer: String,
    over: String,
    damaged: bool,
}
impl Scheme for Toy {
    type Envelope = ToyEnvelope;
    fn id_of(&self, e: &ToyEnvelope) -> String {
        e.claims.clone()
    }
    fn verify(&self, e: &ToyEnvelope, bytes: &[u8]) -> bool {
        !e.damaged && e.claims == e.signer && e.over.as_bytes() == bytes
    }
}
fn toy_envelopes(v: &Value, law: Option<&Law>) -> Vec<ToyEnvelope> {
    each(v, |e| ToyEnvelope {
        claims: text(&e["claims"]),
        signer: text(&e["signer"]),
        over: with_digest(&e["over"], law).to_string(),
        damaged: e["damaged"].as_bool().expect("damaged"),
    })
}
fn real_envelopes(v: &Value, _: Option<&Law>) -> Vec<Envelope> {
    each(v, |e| Envelope {
        public_key: text(&e["publicKey"]),
        signature: text(&e["signature"]),
    })
}

/// The questions that rest on envelopes. A statement that does not read asks for nothing.
fn answer_signed<S: Scheme>(
    scheme: &S,
    envelopes: impl Fn(&Value, Option<&Law>) -> Vec<S::Envelope>,
    worlds: &Worlds,
    v: &Value,
) -> bool {
    let law = v.get("law").map(|l| parse_law(l).expect("law reads"));
    let Ok(statement) = Signable::parse(&with_digest(&v["statement"], law.as_ref())) else {
        return false;
    };
    let envs = envelopes(&v["envelopes"], law.as_ref());
    let domain = text(&v["domain"]);
    let world = |name: &Value| &worlds[name.as_str().expect("world name")];
    match (v["kind"].as_str().expect("kind"), &statement) {
        ("signed", s) => permits_signed(
            scheme,
            world(&v["world"]),
            &left(&v["left"]),
            num(&v["now"]),
            &domain,
            &envs,
            s,
        ),
        ("holds", Signable::Hold(s)) => holds(scheme, &domain, &envs, s),
        ("amendSigned", Signable::Single(s)) => amend_signed(
            scheme,
            &text(&v["keyDomain"]),
            world(&v["world"]),
            num(&v["now"]),
            num(&v["madeAt"]),
            &domain,
            &envs,
            &envelopes(&v["proofs"], law.as_ref()),
            s,
            law.as_ref().expect("a law"),
        )
        .is_some(),
        ("session", Signable::Single(s)) => {
            let recorded = &v["session"];
            let Ok(Signable::Admit(admit)) = Signable::parse(&recorded["statement"]) else {
                return false;
            };
            let session = Session {
                statement: admit,
                envelopes: envelopes(&recorded["envelopes"], None),
                issued: num(&recorded["issued"]),
                world: world(&recorded["world"]).clone(),
                left: left(&recorded["left"]),
            };
            permits_session(
                scheme,
                world(&v["world"]),
                &left(&v["left"]),
                num(&v["now"]),
                &text(&v["letIn"]),
                &domain,
                &session,
                &envs,
                s,
            )
        }
        ("holds" | "amendSigned" | "session", _) => false,
        (kind, _) => panic!("unknown kind {kind}: this crate is behind the model"),
    }
}

fn shelf_answers(worlds: &Worlds, v: &Value) -> bool {
    let (target, read) = (text(&v["target"]), text(&v["act"]));
    let mut shelf = Shelf::default();
    let accepted = each(&v["steps"], |st| {
        let world = worlds[&text(&st["world"])].after(&left(&st["left"]));
        let step = if let Some(s) = st.get("start") {
            ShelfStep::Start {
                by: text(&s["by"]),
                to: texts(&s["to"]),
            }
        } else if let Some(s) = st.get("share") {
            ShelfStep::Share {
                by: text(&s["by"]),
                epoch: usize::try_from(num(&s["epoch"])).expect("epoch"),
                to: text(&s["to"]),
            }
        } else {
            ShelfStep::Write {
                by: text(&st["write"]["by"]),
                record: text(&st["write"]["record"]),
            }
        };
        (world, num(&st["now"]), step)
    })
    .into_iter()
    .map(|(world, now, step)| shelf.step(&|k| can_read(&world, now, &target, &read, k), &step))
    .collect::<Vec<bool>>();
    json!(accepted) == v["accepted"]
        && v["opens"].as_array().expect("opens").iter().all(|o| {
            let want = texts(&o["records"]);
            shelf.opens(&text(&o["key"])) == want.iter().map(String::as_str).collect()
        })
}

fn answer(worlds: &Worlds, v: &Value) -> Value {
    let world = || &worlds[v["world"].as_str().expect("world name")];
    let law = || parse_law(&v["law"]).expect("law reads");
    let joint = || match Signable::parse(&v["statement"]) {
        Ok(Signable::Joint(s)) => s,
        other => panic!("not a joint statement: {other:?}"),
    };
    let yes = match v["kind"].as_str().expect("kind") {
        "joint" => permits_joint(
            world(),
            num(&v["now"]),
            &text(&v["domain"]),
            &texts(&v["keys"]),
            &joint(),
        ),
        "settled" => settled(&joint(), &texts(&v["recordedBy"])),
        "leave" => {
            let Ok(Signable::Leave(s)) = Signable::parse(&v["statement"]) else {
                panic!("not a departure: {v}");
            };
            let keys = texts(&v["keys"]);
            may_leave(world(), &left(&v["left"]), &text(&v["domain"]), &keys, &s)
        }
        "stillLeft" => {
            let target = text(&v["target"]);
            let old = world().law(&target).expect("a law in force");
            let new = parse_law(&v["law"]).expect("law reads");
            let ended = old.still_left(&new, &target, &left(&v["late"]));
            return ended
                .iter()
                .map(|d| json!({"account": d.account, "grant": d.grant, "since": d.since}))
                .collect();
        }
        "permitAfter" => permits_at(
            &world().after(&left(&v["left"])),
            num(&v["now"]),
            &texts(&v["keys"]),
            &text(&v["target"]),
            &text(&v["act"]),
        ),
        "outside" => {
            let t = &v["token"];
            let token = OutsideToken {
                carrier: text(&t["carrier"]),
                target: text(&t["target"]),
                acts: texts(&t["acts"]),
                expires: t.get("expires").map(num),
            };
            permits_outside(
                &world().after(&left(&v["left"])),
                num(&v["now"]),
                &token,
                &text(&v["target"]),
                &text(&v["act"]),
            )
        }
        "letIn" => may_let_in(world(), &text(&v["letIn"]), &admission(&v["admission"])),
        "admitted" => admitted_may(
            &worlds[&text(&v["madeIn"])],
            world(),
            &left(&v["left"]),
            num(&v["now"]),
            &text(&v["letIn"]),
            &texts(&v["keys"]),
            &admission(&v["admission"]),
            &text(&v["target"]),
            &text(&v["act"]),
        ),
        "readers" => {
            let got = readers(
                world(),
                &left(&v["left"]),
                num(&v["now"]),
                &text(&v["target"]),
                &text(&v["act"]),
            );
            let want: BTreeSet<String> = texts(&v["expect"]).into_iter().collect();
            return if got.into_iter().collect::<BTreeSet<_>>() == want {
                v["expect"].clone()
            } else {
                Value::Null
            };
        }
        "shelf" => {
            return if shelf_answers(worlds, v) {
                v["expect"].clone()
            } else {
                json!("no")
            }
        }
        "signed" | "holds" | "amendSigned" | "session" => {
            answer_signed(&Toy, toy_envelopes, worlds, v)
        }
        "newKeys" => new_keys_proven(world(), &text(&v["target"]), &law(), &texts(&v["proven"])),
        "amendProven" => {
            let law = law();
            let evidence = each(&v["evidence"], |e| Signed {
                key: text(&e["key"]),
                statement: single(&e["statement"], Some(&law)),
            });
            amend_proven(
                world(),
                num(&v["now"]),
                num(&v["madeAt"]),
                &text(&v["domain"]),
                &evidence,
                &texts(&v["held"]),
                &single(&v["statement"], Some(&law)),
                &law,
            )
            .is_some()
        }
        "amendNowProven" => amend_now_proven(
            world(),
            num(&v["now"]),
            &texts(&v["keys"]),
            &texts(&v["held"]),
            &text(&v["target"]),
            law(),
        )
        .is_some(),
        "enactProven" => {
            let p = proposal(&v["proposal"]);
            enact_proven(world(), num(&v["now"]), &texts(&v["held"]), &p).is_some()
        }
        "recoverProven" => {
            let p = proposal(&v["proposal"]);
            recover_proven(world(), num(&v["now"]), &texts(&v["held"]), &p).is_some()
        }
        "resolveNewKeys" => {
            let layers = texts(&v["layers"]);
            let layers: Vec<&str> = layers.iter().map(String::as_str).collect();
            resolve_texts(&layers).is_none_or(|l| l.prove_new_keys)
        }
        "law" => read_law(&text(&v["text"])).is_ok(),
        "lawread" => {
            return json!(match open_law(&text(&v["text"])) {
                Reading::Law(_) => "law",
                Reading::UpdateRequired(_) => "update",
                Reading::Malformed(_) => "malformed",
            })
        }
        "lawcheck" => {
            let account = text(&v["account"]);
            read_law(&text(&v["text"])).is_ok_and(|law| {
                let accounts = BTreeMap::from([(account.clone(), law)]);
                permits(
                    &World { accounts },
                    &texts(&v["keys"]),
                    &account,
                    &text(&v["act"]),
                )
            })
        }
        kind => panic!("unknown kind {kind}: this crate is behind the model"),
    };
    json!(yes)
}

#[test]
fn every_extended_vector_matches_the_lean_model() {
    let j = parse_json(include_str!("../conformance/extended-worlds.json")).expect("worlds read");
    let worlds = worlds(&j["worlds"]);
    let mut wrong = vec![];
    let mut lines = 0;
    for (i, line) in include_str!("../conformance/extended.jsonl")
        .lines()
        .enumerate()
    {
        let v: Value = serde_json::from_str(line).expect("vector line");
        lines += 1;
        if answer(&worlds, &v) != v["expect"] {
            wrong.push(format!("line {}: {line}", i + 1));
        }
    }
    assert!(lines > 10_000, "expected the full vector set");
    let first = wrong[..wrong.len().min(10)].join("\n");
    assert!(
        wrong.is_empty(),
        "{} of {lines} disagree:\n{first}",
        wrong.len()
    );
}

#[test]
fn every_case_with_a_real_signature_matches_the_lean_model() {
    let file: Value =
        serde_json::from_str(include_str!("../conformance/signed.json")).expect("signed.json");
    let worlds = worlds(&file["worlds"]);
    let cases = file["cases"].as_array().expect("cases");
    assert!(cases.len() > 700, "expected the full set of cases");
    for (i, v) in cases.iter().enumerate() {
        let got = answer_signed(&P256, real_envelopes, &worlds, v);
        assert_eq!(json!(got), v["expect"], "case {i}: {}", v["why"]);
    }
}
