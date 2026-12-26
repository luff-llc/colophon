//! The kinds a namespace is declared with, and what a reader does with one from a later version.

use super::epochs::{check, epoch, library, plain, NS};
use super::*;

const RULE: &str = "A namespace is declared with the documents of its kinds, sorted by name. A document may say the language it is written in: absent means 1, which is never written. A reader takes from a document in a later language only its name and its version. The namespace is declared all the same, its other kinds read as ever, and each record of that kind is newerFormat. Anything a reader does not know in a document of a language it does know is malformed, and the entry is set aside.";

fn adds(c: &Case, kinds: Value) -> Value {
    json!({"namespaces": [{"namespace": NS, "kinds": kinds}], "epochs": [epoch(c, 1)]})
}

const ONCE: &str = "A section is made once, by the entry namespace.add that names it. Nothing makes it again, with the same kinds or with others, and one made without kinds never gets any. So whether a section has kinds holds from its first record to its last, and with it whether a suggestion in it may say what it was made against (was) or what is to happen if a record is there (ifThere).";
const UPDATE: &str = "kind.update replaces one document of a section made with kinds, or adds one, up to 64. What replaces a document takes every record that one took: it has a higher version, no earlier language, the same merge and required fields, no smaller maxBytes, and every field there was with its type, its items' type and no smaller max. Every step between values stays, whoever may write a field still may, the basis is the same and the fields free of it stay free, the fields written once stay so, and the fields a value requires are the same. A field that was there before gets no steps, writers, once or requirement it had not; a new field may have them from the start. Anything else is malformed. Of a document in a later language only the version and the language are compared.";

const NAMES: &str = "A kind's name is 1 to 128 ASCII letters, digits, `.`, `_` and `-`, and each part between two dots starts with a letter, a digit or `_`. Names that start with colophon. are the engine's own. A tool's name joins the section's name and the kind's with `__`: no section has that in its name or ends with `_`, so the first one says where the kind begins.";

pub fn cases(out: &mut Out) {
    updates(out);
    once(out);
    let card = json!({"name": "card", "version": 1, "merge": "fields", "required": ["title"], "maxBytes": 4096,
        "fields": {"title": {"type": "string", "max": 200}, "tags": {"type": "list", "of": "string", "max": 8}}});
    let tally = json!({"name": "tally", "version": 1, "language": 2, "merge": "counter", "steps": [1, 10]});

    let mut c = library("A kind from a later version stops nobody", RULE);
    let env = plain(&c, "namespace.add", adds(&c, json!([card, tally])), sg![A], 120);
    c.accept(env);
    c.epochs.insert(NS.into(), vec![check(&c, 1)]);
    c.newer_kinds.insert(NS.into(), vec!["tally".into()]);
    c.write(out, "kind-later-language");

    let request = json!({"name": "request", "version": 2, "merge": "fields", "required": ["text"], "maxBytes": 4096,
        "fields": {"text": {"type": "string", "max": 200}, "state": {"type": "string", "max": 20}, "basis": {"type": "id"}},
        "rules": {"basis": "basis", "transitions": {"state": {"": ["waiting"], "waiting": ["working"], "working": ["done", "waiting"]}}}});
    let mut c = library("A kind whose writes name the operation they were based on", RULE);
    let env = plain(&c, "namespace.add", adds(&c, json!([request])), sg![A], 120);
    c.accept(env);
    c.epochs.insert(NS.into(), vec![check(&c, 1)]);
    c.write(out, "kind-basis");

    let without = |field: &str| {
        let mut kind = card.clone();
        kind.as_object_mut().unwrap().remove(field);
        kind
    };
    for (name, title, kinds) in [
        ("kind-first-language-written", "The first language is not written", json!([with(&card, json!({"language": 1}))])),
        ("kind-unknown-merge", "An unknown merge rule in the first language", json!([with(&card, json!({"merge": "counter"}))])),
        ("kind-unknown-field", "An unknown field in the first language", json!([with(&card, json!({"note": "more"}))])),
        ("kind-unknown-rule", "An unknown rule in the first language", json!([with(&request, json!({"rules": {"unique": ["text"]}}))])),
        ("kind-basis-replaced", "A basis is for records merged by fields", json!([with(&request, json!({"merge": "replace"}))])),
        ("kind-unnamed", "A kind without its name", json!([without("name")])),
        ("kind-later-unnamed", "A kind in a later language has a name", json!([{"version": 1, "language": 2}])),
        ("kind-later-reserved", "A kind in a later language takes no name of colophon's",
            json!([with(&tally, json!({"name": "colophon.tally"}))])),
        ("kind-later-unsorted", "Kinds are sorted by name, whatever their language", json!([tally, card])),
    ] {
        let mut c = library(title, RULE);
        let env = plain(&c, "namespace.add", adds(&c, kinds), sg![A], 120);
        c.refuse(env, "malformed");
        c.write(out, name);
    }
}

/// A section made with these kinds, in a library where a new version takes both owners.
fn section(title: &'static str, rule: &'static str, kinds: Value) -> Case {
    let mut c = library(title, rule);
    let env = plain(&c, "namespace.add", adds(&c, kinds), sg![A], 120);
    c.accept(env);
    c.epochs.insert(NS.into(), vec![check(&c, 1)]);
    c
}
fn update(c: &Case, document: &Value, at: i64) -> Value {
    plain(c, "kind.update", json!({"namespace": NS, "document": document}), sg![A, B], at)
}

fn updates(out: &mut Out) {
    let task = json!({"name": "task", "version": 3, "merge": "fields", "required": ["title"], "maxBytes": 4096,
        "fields": {"title": {"type": "string", "max": 200}, "tags": {"type": "list", "of": "string", "max": 8}, "note": {"type": "string"},
            "state": {"type": "string"}, "owner": {"type": "string"}, "seen": {"type": "id"}, "due": {"type": "timestamp"}},
        "rules": {"transitions": {"state": {"": ["open"], "open": ["done"]}}, "writers": {"owner": ["maker"]}, "once": ["owner"],
            "basis": "seen", "basisFree": ["note"], "requiredWhen": {"state=done": ["due"]}}});
    // The next version, with one thing changed: `at` is where, `null` takes it away.
    let next = |changes: &[(&str, Value)]| {
        let mut document = with(&task, json!({"version": 4}));
        for (at, value) in changes {
            let (parent, name) = at.rsplit_once('/').unwrap();
            let parent = document.pointer_mut(parent).unwrap().as_object_mut().unwrap();
            if value.is_null() {
                parent.remove(name).unwrap();
            } else {
                parent.insert(name.into(), value.clone());
            }
        }
        document
    };

    let mut c = section("A new version of a kind takes every record the one before took", UPDATE, json!([task]));
    let wider = next(&[
        ("/maxBytes", json!(8192)),
        ("/fields/title/max", json!(300)),
        ("/fields/tags/max", json!(null)),
        ("/fields/size", json!({"type": "string"})),
        ("/rules/transitions/state", json!({"": ["open", "done"], "open": ["done"], "done": ["open"]})),
        ("/rules/transitions/size", json!({"": ["small"]})),
        ("/rules/writers", json!({"owner": ["controllers", "maker"], "size": ["maker"], "title": ["any"]})),
        ("/rules/once", json!(["owner", "size"])),
        ("/rules/basisFree", json!(["note", "size"])),
        ("/rules/requiredWhen", json!({"state=done": ["due"], "size=small": ["note"]})),
    ]);
    let second = json!({"name": "again", "version": 1, "merge": "append", "required": [], "maxBytes": 64, "fields": {"n": {"type": "integer"}}});
    let tally = json!({"name": "tally", "version": 1, "language": 2, "steps": [1]});
    for (i, document) in [wider.clone(), second, tally.clone()].iter().enumerate() {
        let env = update(&c, document, 130 + i as i64);
        c.accept(env);
    }
    c.newer_kinds.insert(NS.into(), vec!["tally".into()]);
    for document in [&wider, &with(&tally, json!({"version": 1, "steps": []})), &json!({"name": "tally", "version": 2, "merge": "append", "required": [], "maxBytes": 64, "fields": {}})] {
        let env = update(&c, document, 140);
        c.refuse(env, "malformed");
    }
    for document in [with(&tally, json!({"version": 2, "steps": "other"})), json!({"name": "task", "version": 5, "language": 2})] {
        let env = update(&c, &document, 141);
        c.accept(env);
    }
    c.newer_kinds.insert(NS.into(), vec!["tally".into(), "task".into()]);
    c.write(out, "kind-update");

    let mut c = section("A new version of a kind takes nothing away", UPDATE, json!([task]));
    for changes in [
        vec![("/version", json!(3))],
        vec![("/version", json!(2))],
        vec![("/merge", json!("replace")), ("/rules", json!(null))],
        vec![("/required", json!([]))],
        vec![("/required", json!(["note", "title"]))],
        vec![("/maxBytes", json!(4095))],
        vec![("/fields/note", json!(null)), ("/rules/basisFree", json!(null))],
        vec![("/fields/note/type", json!("json"))],
        vec![("/fields/tags/of", json!("id"))],
        vec![("/fields/title/max", json!(199))],
        vec![("/fields/note/max", json!(100))],
        vec![("/rules", json!(null))],
        vec![("/rules/transitions", json!(null))],
        vec![("/rules/transitions/state/open", json!(null))],
        vec![("/rules/transitions/state/open", json!(["open"]))],
        vec![("/rules/transitions/title", json!({"": ["One"]}))],
        vec![("/rules/writers", json!(null))],
        vec![("/rules/writers/owner", json!(["controllers"]))],
        vec![("/rules/writers/note", json!(["maker"]))],
        vec![("/rules/basis", json!(null)), ("/rules/basisFree", json!(null))],
        vec![("/fields/other", json!({"type": "id"})), ("/rules/basis", json!("other"))],
        vec![("/rules/basisFree", json!(null))],
        vec![("/rules/basisFree", json!(["title"]))],
        vec![("/rules/once", json!(null))],
        vec![("/rules/once", json!(["note", "owner"]))],
        vec![("/rules/requiredWhen", json!(null))],
        vec![("/rules/requiredWhen/state=done", json!(["due", "note"]))],
        vec![("/rules/requiredWhen/state=open", json!(["note"]))],
    ] {
        let env = update(&c, &next(&changes), 130);
        c.refuse(env, "malformed");
    }
    c.write(out, "kind-update-takes-away");

    let mut c = section("Who makes a new version of a kind, and what the entry holds", UPDATE, json!([task]));
    let alone = plain(&c, "kind.update", json!({"namespace": NS, "document": next(&[])}), sg![A], 130);
    c.refuse(alone, "badSignature");
    for fields in [
        json!({"namespace": NS, "document": next(&[]), "note": "more"}),
        json!({"namespace": NS}),
        json!({"namespace": "other", "document": next(&[])}),
        json!({"namespace": NS, "document": next(&[("/note", json!("more"))])}),
    ] {
        let env = plain(&c, "kind.update", fields, sg![A, B], 131);
        c.refuse(env, "malformed");
    }
    c.write(out, "kind-update-refused");

    let named = |n: usize| json!({"name": format!("kind{n:02}"), "version": 1, "merge": "append", "required": [], "maxBytes": 64, "fields": {"n": {"type": "integer"}}});
    let mut c = section("A section has at most 64 kinds", UPDATE, (0..63).map(named).collect());
    let env = update(&c, &named(63), 130);
    c.accept(env);
    let env = update(&c, &named(64), 131);
    c.refuse(env, "malformed");
    let env = update(&c, &with(&named(5), json!({"version": 2})), 132);
    c.accept(env);
    c.write(out, "kind-update-most");

    let called = |name: &str| with(&named(0), json!({"name": name}));
    let longest = "a".repeat(128);
    let mut c = section("The names a kind may have", NAMES, json!([called("_action"), called("_view"), called("note")]));
    for (i, name) in ["_", "0", "Note-1.b", "a__b", "a_", "a-", "a._b", "__", "a.__", "__proto__", "_colophon.a", "Colophon.a", "colophon", &longest].iter().enumerate() {
        let env = update(&c, &called(name), 130 + i as i64);
        c.accept(env);
    }
    let too_long = format!("{longest}a");
    let refused = ["", ".", "..", ".a", "a.", "a..b", "-a", "a.-b", "a b", "a/b", "@a", "\u{e9}", "colophon.a", &too_long];
    for name in refused {
        let env = update(&c, &called(name), 150);
        c.refuse(env, "malformed");
    }
    c.write(out, "kind-names");

    // The same where a section is made, and what the section itself may be called. One word apart, an entry is taken.
    let mut c = library("The names a section and its first kinds may have", NAMES);
    let made = |c: &Case, section: &str, kind: &str| {
        let mut fields = adds(c, json!([called(kind)]));
        fields["namespaces"][0]["namespace"] = json!(section);
        fields["epochs"][0]["namespace"] = json!(section);
        fields
    };
    let names = refused.iter().map(|kind| (NS, *kind)).chain(["_a", "a_", "a__b", "a._b", "-a", "__proto__"].map(|section| (section, "note")));
    for (section, kind) in names {
        let env = plain(&c, "namespace.add", made(&c, section, kind), sg![A], 120);
        c.refuse(env, "malformed");
    }
    let env = plain(&c, "namespace.add", made(&c, NS, "__proto__"), sg![A], 120);
    c.accept(env);
    c.epochs.insert(NS.into(), vec![check(&c, 1)]);
    c.write(out, "kind-names-first");
}

fn once(out: &mut Out) {
    let card = json!({"name": "card", "version": 1, "merge": "fields", "required": [], "maxBytes": 4096, "fields": {"title": {"type": "string"}}});
    let mut c = section("A section made without kinds never gets them", ONCE, json!([]));
    let env = update(&c, &card, 130);
    c.refuse(env, "malformed");
    let env = plain(&c, "namespace.add", adds(&c, json!([card])), sg![A], 131);
    c.refuse(env, "malformed");
    c.write(out, "section-without-kinds");

    let mut c = section("A section is made once", ONCE, json!([card]));
    for kinds in [json!([card]), json!([]), json!([with(&card, json!({"version": 2}))])] {
        let env = plain(&c, "namespace.add", adds(&c, kinds), sg![A], 130);
        c.refuse(env, "malformed");
    }
    let mut twice = adds(&c, json!([card]));
    twice["namespaces"] = json!([{"namespace": "other", "kinds": []}, {"namespace": "other", "kinds": []}]);
    let env = plain(&c, "namespace.add", twice, sg![A], 131);
    c.refuse(env, "malformed");
    c.write(out, "section-twice");
}
