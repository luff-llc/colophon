//! One library's life through the named acts, judged at every step by the model's own checker.
//! The acts only build laws; `amend` under the law in force is what lets each one in.

use colophon_law::model::{
    amend, amend_now, enact, permits_at, propose, warnings, Law, Level, Validator, Warning, World,
};
use colophon_law::modules::grants::{founding, readers_changed, scope_of, Access, Scope};
use colophon_law::modules::validators::Standing;
use colophon_law::modules::{actors, guards, places, recovery, validators, Change};
use colophon_law::store::account_id;

const LIB: &str = "library";

fn world(law: Law) -> World {
    World {
        accounts: [(LIB.to_owned(), law)].into(),
    }
}

fn keys(ks: &[&str]) -> Vec<String> {
    ks.iter().map(|k| (*k).to_owned()).collect()
}

fn scope(pairs: &[(&str, Access)]) -> Scope {
    pairs.iter().map(|(ns, a)| ((*ns).to_owned(), *a)).collect()
}

/// Adopt `next` as `signer`, or panic: the law in force must allow it.
fn adopt(w: &World, signer: &[&str], next: Law) -> World {
    amend(w, &keys(signer), LIB, next).expect("the law in force allows this change")
}

fn adopt_change(w: &World, signer: &[&str], change: Change) -> World {
    let mut next = adopt(w, signer, change.law);
    next.accounts.extend(change.created);
    next
}

fn law(w: &World) -> &Law {
    &w.accounts[LIB]
}

fn may(w: &World, who: &[&str], act: &str) -> bool {
    permits_at(w, 100, &keys(who), LIB, act)
}

#[test]
fn a_library_from_one_silent_key_to_apps_agents_homes_and_recovery() {
    // One silent device key: it does everything, nothing is asked.
    let mut w = world(founding("phone"));
    assert!(may(&w, &["phone"], "reading.books.write"));
    assert!(may(&w, &["phone"], "export"));
    assert!(!may(&w, &["stranger"], "reading.books.read"));

    // A second device for everyday use, then a passkey that can change the rules.
    w = adopt(
        &w,
        &["phone"],
        validators::device_add(law(&w), "tablet", Standing::Use).expect("the act builds"),
    );
    assert!(may(&w, &["tablet"], "reading.books.write"));
    assert!(!may(&w, &["tablet"], "export"));
    assert!(
        amend(&w, &keys(&["tablet"]), LIB, founding("tablet")).is_none(),
        "an everyday device cannot change the rules"
    );
    w = adopt(
        &w,
        &["phone"],
        validators::passkey_add(law(&w), "passkey").expect("the act builds"),
    );
    assert!(
        !may(&w, &["passkey"], "reading.books.read"),
        "a passkey is not an everyday key"
    );
    assert!(
        validators::passkey_add(law(&w), "passkey").is_err(),
        "adding a key twice is refused"
    );

    // An app is an account the library owns; the library grants the account, not the key.
    let app_law = actors::owned_law(LIB, &keys(&["phone", "tablet"])).expect("the act builds");
    let app = account_id(&app_law, "sepia");
    let change = actors::app_add(
        law(&w),
        LIB,
        &app,
        &keys(&["phone", "tablet"]),
        &scope(&[("reading.books", Access::Write), ("notes", Access::Read)]),
    )
    .expect("the act builds");
    assert_eq!(change.created[&app], app_law);
    w = adopt_change(&w, &["passkey"], change);
    assert!(!warnings(&w, LIB)
        .iter()
        .any(|x| matches!(x, Warning::NamesMissingAccount(_))));
    assert_eq!(
        actors::holder_account(law(&w), &actors::grant_id("app", &app)),
        Some(app.clone())
    );
    // Only the library can change the app's own law.
    assert!(amend(&w, &keys(&["tablet"]), &app, founding("tablet")).is_none());
    assert!(amend(&w, &keys(&["passkey"]), &app, app_law.clone()).is_some());

    // Narrow the app: the scope written is the scope held, and notes gets a new epoch.
    let before = law(&w).clone();
    w = adopt(
        &w,
        &["phone"],
        actors::app_access(law(&w), &app, &scope(&[("reading.books", Access::Read)]))
            .expect("the act builds"),
    );
    let g = colophon_law::modules::grant(law(&w), &actors::grant_id("app", &app))
        .expect("the act builds");
    assert_eq!(scope_of(g), scope(&[("reading.books", Access::Read)]));
    assert_eq!(readers_changed(&before, law(&w)), vec!["notes".to_owned()]);

    // An agent on its own key: propose only, until a date, and nothing else.
    w = adopt(
        &w,
        &["phone"],
        actors::agent_add(
            law(&w),
            "claude",
            Validator::Key("agent".into()),
            &scope(&[("reading.books", Access::Propose)]),
            200,
            false,
        )
        .expect("the act builds"),
    );
    assert!(
        may(&w, &["agent"], "reading.books.read"),
        "propose reads the whole namespace"
    );
    assert!(may(&w, &["agent"], "reading.books.propose"));
    assert!(!may(&w, &["agent"], "reading.books.write"));
    assert!(!may(&w, &["agent"], "notes.read"));
    assert!(
        !permits_at(&w, 201, &keys(&["agent"]), LIB, "reading.books.read"),
        "an agent's grant ends"
    );
    assert!(actors::agent_add(
        law(&w),
        "open",
        Validator::Anyone,
        &scope(&[("notes", Access::Read)]),
        200,
        false
    )
    .is_err());

    // An exit carries data out and cannot be undone; ending it stops what comes after.
    assert!(!guards::reversible("exit.allow"));
    w = adopt(
        &w,
        &["phone"],
        actors::exit_allow(
            law(&w),
            "chat",
            Validator::Key("relay".into()),
            &scope(&[("reading.books", Access::Read)]),
            150,
        )
        .expect("the act builds"),
    );
    assert!(may(&w, &["relay"], "reading.books.read"));
    let before = law(&w).clone();
    w = adopt(
        &w,
        &["phone"],
        actors::exit_end(law(&w), "chat").expect("the act builds"),
    );
    assert!(!may(&w, &["relay"], "reading.books.read"));
    assert_eq!(
        readers_changed(&before, law(&w)),
        vec!["reading.books".to_owned()]
    );

    // Homes are places: they carry and order, and read nothing.
    w = adopt(
        &w,
        &["phone"],
        places::home_add(law(&w), "home-a").expect("the act builds"),
    );
    w = adopt(
        &w,
        &["phone"],
        places::home_add(law(&w), "home-b").expect("the act builds"),
    );
    assert_eq!(
        places::homes(law(&w)),
        vec!["home-a".to_owned(), "home-b".to_owned()]
    );
    assert_eq!(places::main_home(law(&w)).as_deref(), Some("home-a"));
    assert!(may(&w, &["home-a"], places::ORDER) && may(&w, &["home-b"], places::CARRY));
    assert!(
        !may(&w, &["home-a"], "reading.books.read"),
        "carrying is not reading"
    );
    assert!(
        amend(&w, &keys(&["home-a"]), LIB, founding("home-a")).is_none(),
        "carrying is not deciding"
    );
    w = adopt(
        &w,
        &["phone"],
        places::home_main(law(&w), "home-b").expect("the act builds"),
    );
    assert!(!may(&w, &["home-a"], places::ORDER));
    w = adopt(
        &w,
        &["phone"],
        places::home_remove(law(&w), "home-b").expect("the act builds"),
    );
    assert_eq!(
        places::main_home(law(&w)).as_deref(),
        Some("home-a"),
        "the remaining home orders"
    );

    // Guards and recovery are values in the law.
    w = adopt(
        &w,
        &["phone"],
        guards::level_set(law(&w), "notes.write", Level::Sensitive).expect("the act builds"),
    );
    assert!(!may(&w, &["tablet"], "notes.write") && may(&w, &["phone"], "notes.write"));
    assert!(guards::level_set(law(&w), "notes.write", Level::Amend).is_err());
    w = adopt(
        &w,
        &["phone"],
        recovery::recovery_set(law(&w), Validator::Key("paper".into()), 3 * 86_400),
    );
    w = adopt(
        &w,
        &["phone"],
        guards::delay_set(law(&w), 3_600, Validator::Key("tablet".into())),
    );
    assert!(
        amend_now(&w, 100, &keys(&["phone"]), LIB, founding("phone")).is_none(),
        "with a delay, a change is proposed and waits"
    );
    let waiting =
        propose(&w, 100, &keys(&["phone"]), LIB, founding("phone")).expect("the owner proposes");
    assert!(enact(&w, 3_699, &waiting).is_none() && enact(&w, 3_700, &waiting).is_some());
    assert_eq!(
        (law(&w).amend_delay, law(&w).recovery_delay),
        (3_600, 3 * 86_400)
    );
}

#[test]
fn removing_keys_narrows_and_never_hides_a_lockout() {
    let mut w = world(founding("phone"));
    w = adopt(
        &w,
        &["phone"],
        validators::device_add(law(&w), "laptop", Standing::Owner).expect("the act builds"),
    );
    w = adopt(
        &w,
        &["phone"],
        actors::agent_add(
            law(&w),
            "bot",
            Validator::Key("laptop".into()),
            &scope(&[("notes", Access::Write)]),
            500,
            false,
        )
        .expect("the act builds"),
    );

    // Removing the laptop takes it out of every level and drops the grant only it held.
    w = adopt(
        &w,
        &["laptop"],
        validators::key_remove(law(&w), "laptop").expect("the act builds"),
    );
    assert!(!may(&w, &["laptop"], "notes.read"));
    assert!(law(&w).grants.is_empty());
    assert_eq!(law(&w).amend, Validator::Key("phone".into()));
    assert!(
        validators::key_remove(law(&w), "laptop").is_err(),
        "a key that is not there cannot be removed"
    );

    // Removing the last key is legal and is flagged, not prevented.
    let frozen = validators::key_remove(law(&w), "phone").expect("the act builds");
    let after = adopt(&w, &["phone"], frozen);
    let flags = warnings(&after, LIB);
    assert!(flags.contains(&Warning::LawFrozen) && flags.contains(&Warning::LockedOut));
}

#[test]
fn a_threshold_keeps_its_count_when_a_key_leaves() {
    use colophon_law::modules::{or, without};
    let k = |s: &str| Validator::Key(s.into());
    let two_of_three = Validator::AtLeast(2, vec![k("a"), k("b"), k("c")]);
    assert_eq!(
        without(&two_of_three, &k("c")),
        Validator::AtLeast(2, vec![k("a"), k("b")])
    );
    assert_eq!(
        without(&Validator::AtLeast(2, vec![k("a"), k("b")]), &k("b")),
        Validator::Nobody
    );
    assert_eq!(
        without(&Validator::both(k("a"), k("b")), &k("b")),
        Validator::Nobody
    );
    assert_eq!(without(&Validator::either(k("a"), k("b")), &k("b")), k("a"));
    assert_eq!(
        or(&k("a"), k("b")),
        Validator::AtLeast(1, vec![k("a"), k("b")])
    );
    assert_eq!(or(&or(&k("a"), k("b")), k("b")), or(&k("a"), k("b")));
    assert_eq!(or(&Validator::Nobody, k("a")), k("a"));
}

#[test]
fn every_act_is_reached_by_its_one_name() {
    use colophon_law::modules::named::{build, ACTS};
    use serde_json::json;
    let start = founding("phone");
    let scribe: serde_json::Value =
        serde_json::from_str(include_str!("../examples/modules/scribe.json")).expect("the sample");
    let args = [
        json!({"key": "tablet", "standing": "use"}),
        json!({"key": "tablet"}),
        json!({"member": "reader", "passOn": false}),
        json!({"member": "reader"}),
        json!({"member": "reader", "scope": {"notes": "read"}, "expires": 900}),
        json!({"member": "reader"}),
        json!({"key": "passkey"}),
        json!({"key": "yubikey"}),
        json!({"key": "passkey"}),
        json!({"key": "partner"}),
        json!({"key": "partner"}),
        json!({"key": "ci", "services": {"urn:staging": ["deploy"]}, "expires": 500, "longest": 60}),
        json!({"key": "ci"}),
        json!({"keys": ["phone"], "nonce": "sepia", "scope": {"reading.books": "write"}}),
        json!({"account": "", "scope": {"reading.books": "read"}}),
        json!({"account": ""}),
        json!({"name": "claude", "holder": {"key": "agent"}, "scope": {"notes": "propose"}, "expires": 500}),
        json!({"name": "claude"}),
        json!({"key": "mini", "nonce": "mini", "scope": {"machines": "write"}}),
        json!({"account": ""}),
        json!({"name": "chat", "holder": {"key": "relay"}, "scope": {"notes": "read"}, "expires": 500}),
        json!({"name": "chat"}),
        json!({"home": "home-a"}),
        json!({"home": "home-b"}),
        json!({"home": "home-a"}),
        json!({"who": {"key": "paper"}, "seconds": 259200}),
        json!({"seconds": 3600, "veto": "nobody"}),
        json!({"act": "notes.write", "level": "sensitive"}),
        json!({"module": scribe.clone(), "keys": ["phone"], "settings": {"hours": {"from": "8h"}}}),
        json!({"module": scribe}),
        json!({"name": "scribe"}),
    ];
    // Run the list in order as one history; an act that names an account takes the last one made.
    let mut w = world(start);
    let mut last = String::new();
    for (act, mut arg) in ACTS.into_iter().zip(args) {
        if arg.get("account").is_some() {
            arg["account"] = json!(last);
        }
        if act == "home.main" {
            w = adopt(
                &w,
                &["phone"],
                places::home_add(law(&w), "home-b").expect("the act builds"),
            );
        }
        let change = build(law(&w), LIB, act, &arg).unwrap_or_else(|e| panic!("{act}: {e}"));
        if let Some(id) = change.created.keys().next() {
            last = id.clone();
        }
        w = adopt_change(&w, &["phone", "partner"], change);
    }
    assert_eq!(law(&w).revision, ACTS.len() as u64 + 1);

    // An argument the act does not define, a missing one, and an unknown act are refused.
    assert!(build(
        law(&w),
        LIB,
        "home.add",
        &json!({"home": "x", "main": true})
    )
    .is_err());
    assert!(build(law(&w), LIB, "home.add", &json!({})).is_err());
    assert!(build(law(&w), LIB, "app.default", &json!({})).is_err());
}

#[test]
fn a_member_is_held_to_less_and_let_up_again() {
    use colophon_law::modules::grants::{
        limited, member_access, member_add, member_grant, member_limit, scope_of, Access, Scope,
    };
    let start = founding("phone");
    let law0 = member_add(&start, "reader", false).expect("add reader");
    assert!(!limited(member_grant(&law0, "reader").expect("initial reader grant")), "a member starts with its terms");
    let read: Scope = [("notes".to_string(), Access::Read)].into_iter().collect();
    let held = member_limit(&law0, "reader", &read, Some(900)).expect("limit reader");
    let g = member_grant(&held, "reader").expect("limited reader grant");
    assert!(limited(g));
    assert_eq!(scope_of(g), read);
    assert_eq!(g.expires, Some(900));
    assert!(member_limit(&law0, "reader", &Scope::new(), None).is_err(), "nothing left is a removal");
    assert!(member_limit(&law0, "stranger", &read, None).is_err());
    // Given more later: the hold lets up to what is given, and keeps the rest.
    let more: Scope = [("notes".to_string(), Access::Write), ("books".to_string(), Access::Read)]
        .into_iter()
        .collect();
    let widened = member_access(&held, "reader", &more, None).expect("grant wider access");
    assert_eq!(scope_of(member_grant(&widened, "reader").expect("updated grant")), more);
    // A member with no hold is left as it is.
    assert_eq!(member_access(&law0, "reader", &more, Some(5)).expect("preserve existing terms"), law0);
}
