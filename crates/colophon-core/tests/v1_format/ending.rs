//! `end`: members ended by signers the law lets do that, without a change of law.

use super::*;

const RULE: &str = "Whoever the law permits member.remove ends members with the operation end, alone and at once, even where a change of law needs more owners or a wait. A law that does not list the act keeps it for the amend level. Each member's own grant ends, and every other grant of the library's law, or of an account it owns, that nobody else holds; a grant it holds with others stays, until the last of them is out. A key that the law's own rules name is not out: it keeps what it holds beside its membership until a change of law. A change signed before gives it nothing when it takes effect, under any grant only it holds, or holds with others who are not in. removed names exactly everyone who ends. The law, its revision and whatever waits stay.";

/// Two owners change the law together, after 100 s; each ends members if the act is `listed`. The
/// agent holds a grant of its own beside its membership, and one with a helper.
fn setup(title: &'static str, listed: bool) -> (Case, Key) {
    let mut c = Case::new(title, RULE, &A);
    let home = c.home(&A, 10);
    let (a, b, agent) = (key(&*A), key(&*B), key(&*AGENT_K));
    let either = at_least(1, &[a.clone(), b.clone()]);
    let mut l = c.next(json!({
        "use": either, "sensitive": either, "amend": at_least(2, &[a, b]), "amendDelay": 100,
        "defaultLevel": "amend",
    }));
    l["levels"]["publish"] = json!("sensitive");
    l["levels"]["notes.write"] = json!("use");
    if listed {
        l["levels"]["member.remove"] = json!("sensitive");
    }
    l["grants"].as_array_mut().unwrap().extend([
        member_grant(&AGENT_K),
        grant("desk", agent.clone(), &["notes.write"]),
        grant("shared", at_least(1, &[agent, key(&*K1)]), &["notes.write"]),
    ]);
    let mut e = c.change("amend", &l, sg![A], 60);
    e.keys = vec![descriptor(&*B, "Owner"), descriptor(&*K1, "Helper")];
    e.fields["members"] = json!([agent_item(&c.id(), &AGENT_K)]);
    let env = c.sign(&e);
    c.installed(env, &l);
    c.members.push(AGENT_K.id.clone());
    (c, home)
}

/// The statement as one about a law instead of an act.
fn with_amend(statement: &Value) -> Value {
    let mut s = with(statement, json!({"amend": "0".repeat(64)}));
    s.as_object_mut().unwrap().remove("act");
    s
}

pub(super) fn end<'a>(c: &Case, removed: Value, signers: &[&'a dyn Signer], at: i64) -> Entry<'a> {
    Entry { fields: json!({"removed": removed}), ..c.act("end", "member.remove", signers, at) }
}

/// What an end says is kept of the agent, with other fields.
fn keeps(fields: Value) -> Value {
    json!({"removed": [with(&nothing_kept(&AGENT_K), fields)]})
}
/// Chain heads of one namespace, each a digest of one digit.
fn heads(digits: &[&str]) -> Value {
    let head = |d: &&str| json!({"namespace": "notes", "digest": format!("{d:0>64}")});
    digits.iter().map(head).collect()
}
const SEVENTEEN: [&str; 17] =
    ["0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "a", "b", "c", "d", "e", "f", "10"];

/// The agent is out, by an entry that ends its own grant and the one it holds alone.
fn out_goes_the_agent(c: &mut Case, env: Value) {
    let me = c.id();
    c.left(env, &me, &AGENT_K.id, 2);
    c.ended.push((me, "desk".into(), 2));
}

pub fn cases(out: &mut Out) {
    let gone = json!([nothing_kept(&AGENT_K)]);
    let (mut c, home) = setup("One owner ends a member alone", true);
    let good = |c: &Case| end(c, gone.clone(), sg![B], 120);
    type Edit<'a> = Box<dyn Fn(&mut Entry) + 'a>;
    let refused: Vec<(Edit, &str)> = vec![
        (Box::new(|e| e.signers = sg![K1].to_vec()), "badSignature"),
        (Box::new(|e| e.signers = sg![AGENT_K].to_vec()), "badSignature"),
        (Box::new(|e| e.statement["act"] = json!("publish")), "malformed"),
        (Box::new(|e| e.operation = "act"), "malformed"),
        (Box::new(|e| e.statement = with_amend(&e.statement)), "malformed"),
        (Box::new(|e| e.operation = "admit"), "malformed"),
        (Box::new(|e| e.keys = vec![descriptor(&*K2, "More")]), "malformed"),
        (Box::new(|e| e.fields = json!({})), "malformed"),
        (Box::new(|e| e.fields = json!({"removed": []})), "malformed"),
        (Box::new(|e| e.fields = json!({"removed": [nothing_kept(&K1)]})), "malformed"),
        (Box::new(|e| e.fields = json!({"removed": [nothing_kept(&home)]})), "malformed"),
        (Box::new(|e| e.fields = json!({"removed": [nothing_kept(&AGENT_K), nothing_kept(&AGENT_K)]})), "malformed"),
        (Box::new(|e| e.fields = keeps(json!({"kept": ["b".repeat(64), "a".repeat(64)]}))), "malformed"),
        (Box::new(|e| e.fields = keeps(json!({"kept": ["a".repeat(63)]}))), "malformed"),
        (Box::new(|e| e.fields = keeps(json!({"kept": [["a".repeat(64)]]}))), "malformed"),
        (Box::new(|e| e.fields = keeps(json!({"heads": heads(&["b", "a"])}))), "malformed"),
        (Box::new(|e| e.fields = keeps(json!({"heads": heads(&SEVENTEEN)}))), "malformed"),
        (Box::new(|e| e.fields = keeps(json!({"note": "more"}))), "malformed"),
        (Box::new(|e| e.fields = with(&e.fields, json!({"retained": []}))), "malformed"),
        (Box::new(|e| e.edit = Box::new(|body| body["revision"] = json!(1))), "malformed"),
        (Box::new(|e| e.statement["seen"][0]["revision"] = json!(1)), "malformed"),
    ];
    for (edit, code) in &refused {
        let mut e = good(&c);
        edit(&mut e);
        let env = c.sign(&e);
        c.refuse(env, code);
    }
    let env = c.sign(&good(&c));
    out_goes_the_agent(&mut c, env);
    let env = c.sign(&end(&c, gone.clone(), sg![B], 130));
    c.refuse(env, "malformed");
    c.answer(sg![AGENT_K], "member", 130, false);
    c.answer(sg![AGENT_K], "notes.write", 130, true);
    c.answer(sg![K1], "notes.write", 130, true);
    c.write(out, "end-member");

    let (mut c, _) = setup("A law that does not list the act keeps it for the amend level", false);
    let env = c.sign(&end(&c, gone.clone(), sg![A], 120));
    c.refuse(env, "badSignature");
    let env = c.sign(&end(&c, gone.clone(), sg![A, B], 120));
    out_goes_the_agent(&mut c, env);
    c.write(out, "end-member-unlisted");

    let (mut c, home) = setup("A change that waited does not bring an ended member back", true);
    let mut wanted = c.next(json!({"recovery": key(&*A)}));
    for g in wanted["grants"].as_array_mut().unwrap() {
        if g["id"] == "desk" {
            g["acts"] = json!(["notes.write", "publish"]);
        }
    }
    wanted["levels"]["notes.list"] = json!("use");
    // Grants the law did not have when the agent was put out.
    wanted["grants"].as_array_mut().unwrap().extend([
        with(
            &grant("gate", key(&*AGENT_K), &["publish"]),
            json!({"reach": "sensitive"}),
        ),
        with(
            &grant("list", at_least(1, &[key(&*AGENT_K)]), &["publish"]),
            json!({"reach": "sensitive"}),
        ),
        // Not the agent's alone: this one stays.
        grant(
            "open",
            at_least(1, &[key(&*AGENT_K), json!("anyone")]),
            &["notes.list"],
        ),
    ]);
    let p = c.propose("propose", &wanted, sg![A, B], 100);
    c.receipts.push(c.receipt(&home, &p, 110));
    let env = c.sign(&end(&c, gone.clone(), sg![A], 120));
    out_goes_the_agent(&mut c, env);
    let mut done = Case {
        chain: c.chain.clone(),
        law: c.law.clone(),
        receipts: c.receipts.clone(),
        members: c.members.clone(),
        ended: c.ended.clone(),
        ..Case::new("A change that waited takes effect after a member was ended", RULE, &A)
    };
    c.write(out, "end-while-waiting");
    let env = done.enact(&p, 210);
    done.installed(env, &wanted);
    for id in ["desk", "gate", "list"] {
        done.ended.push((done.id(), id.into(), 3));
    }
    done.answer(sg![AGENT_K], "member", 210, false);
    done.answer(sg![AGENT_K], "publish", 210, false);
    done.answer(sg![AGENT_K], "notes.list", 210, true);
    done.write(out, "end-then-change");

    one_after_the_other(out);
    with_who_the_change_ends(out);
    a_watcher_keeps_its_grants(out);
}

/// Members `first` and `second` hold the grant "hands" together: either alone may use it.
struct Two {
    first: Key,
    second: Key,
    agreements: [Key; 2],
}

fn two() -> Two {
    let part = |of: &str| derived(&format!("v1/hands/{of}"));
    Two {
        first: part("first"),
        second: part("second"),
        agreements: ["first/agreement", "second/agreement"].map(part),
    }
}

impl Two {
    fn hands(&self) -> Value {
        let either = at_least(1, &[key(&self.first), key(&self.second)]);
        with(&grant("hands", either, &["publish"]), json!({"reach": "sensitive"}))
    }
    /// A 1.0 library with both in and `rules` for the rest of its law, at revision 2.
    fn library(&self, title: &'static str, rules: Value, keys: Vec<Value>) -> (Case, Key) {
        let mut c = Case::new(title, RULE, &A);
        let home = c.home(&A, 10);
        let mut l = c.next(with(&json!({"defaultLevel": "sensitive"}), rules));
        l["grants"].as_array_mut().unwrap().extend([
            member_grant(&self.first),
            member_grant(&self.second),
            self.hands(),
        ]);
        let mut e = c.change("amend", &l, sg![A], 60);
        e.keys = keys;
        e.fields["members"] = json!([
            asks(&c.id(), &self.first, &self.agreements[0], for_a_day()),
            asks(&c.id(), &self.second, &self.agreements[1], for_a_day()),
        ]);
        let env = c.sign(&e);
        c.installed(env, &l);
        c.members.extend([self.first.id.clone(), self.second.id.clone()]);
        (c, home)
    }
}

/// An owner's or watcher's other grants, once it is no member and a change that waited is in force.
fn a_watcher_keeps_its_grants(out: &mut Out) {
    let who = two();
    let rules = json!({"recovery": key(&*B), "recoveryDelay": 100, "veto": key(&who.first)});
    let title = "A change that waited takes nothing from a watcher that is no longer a member";
    let (mut c, home) = who.library(title, rules, vec![descriptor(&*B, "Recovery")]);
    let wanted = c.next(json!({"recoveryDelay": 200}));
    let p = c.sign(&c.change("proposeRecovery", &wanted, sg![B], 80));
    c.accept(p.clone());
    c.receipts.push(c.receipt(&home, &p, 90));
    goes(&mut c, &who.first, 120);
    let env = c.enact(&p, 190);
    c.installed(env, &wanted);
    c.answer(sg![who.first], "publish", 220, true);
    c.answer(sg![who.first], "member", 220, false);
    c.write(out, "end-a-watcher-then-change");

    // The change itself takes the key out of the law's rules, so it is out like anyone.
    let title = "A change that waited ends the grants of a watcher that it makes one no longer";
    let rules = json!({"recovery": key(&*B), "recoveryDelay": 100, "veto": key(&who.first)});
    let (mut c, home) = who.library(title, rules, vec![descriptor(&*B, "Recovery")]);
    let mut wanted = c.next(json!({"veto": "nobody"}));
    wanted["grants"].as_array_mut().unwrap().iter_mut().filter(|g| g["id"] == "hands")
        .for_each(|g| g["holder"] = key(&who.first));
    let p = c.sign(&c.change("proposeRecovery", &wanted, sg![B], 80));
    c.accept(p.clone());
    c.receipts.push(c.receipt(&home, &p, 90));
    goes(&mut c, &who.first, 120);
    let env = c.enact(&p, 190);
    c.installed(env, &wanted);
    c.ended.push((c.id(), "hands".into(), 3));
    c.answer(sg![who.first], "publish", 220, false);
    c.write(out, "end-then-change-ends-a-watcher");
}

fn for_a_day() -> Value {
    json!({"services": [{"audience": AUD, "purposes": ["task.read"]}], "expires": ts(86_400)})
}

fn goes(c: &mut Case, member: &Key, at: i64) {
    let env = c.sign(&end(c, json!([nothing_kept(member)]), sg![A], at));
    let me = c.id();
    c.left(env, &me, &member.id, 2);
}

fn one_after_the_other(out: &mut Out) {
    let who = two();
    let (mut c, _) = who.library("A grant two members hold ends when both are out", json!({}), vec![]);
    goes(&mut c, &who.first, 120);
    // A change of law in between forgets nobody.
    let same = c.law.clone();
    c.amend(&same, sg![A], 130);
    goes(&mut c, &who.second, 140);
    c.ended.push((c.id(), "hands".into(), 2));
    c.answer(sg![who.first], "publish", 150, false);
    c.answer(sg![who.second], "publish", 150, false);
    c.write(out, "end-one-after-the-other");

    // Whichever goes first: the law's own rules name one of them.
    for (name, title, first) in [
        ("end-beside-a-watcher", "A watcher's grant stays when another holder ends after it", true),
        ("end-a-watcher-last", "A watcher's grant stays when it ends last", false),
    ] {
        let (mut c, _) = who.library(title, json!({"veto": key(&who.first)}), vec![]);
        let order = if first { [&who.first, &who.second] } else { [&who.second, &who.first] };
        goes(&mut c, order[0], 120);
        goes(&mut c, order[1], 140);
        c.answer(sg![who.first], "member", 150, false);
        c.write(out, name);
    }

    // An app's own rules are not the library's: naming a key there keeps none of its grants here.
    for (name, title, first) in [
        ("end-an-apps-watcher-first", "A watcher of an app keeps no grant of the library's when it ends first", true),
        ("end-an-apps-watcher-last", "A watcher of an app keeps no grant of the library's when it ends last", false),
    ] {
        let (mut c, _) = who.library(title, json!({}), vec![]);
        let founding = with(&law(key(&*K1)), json!({"amend": account(&c.id(), "amend"), "veto": key(&who.first)}));
        let app = account_of(&founding, "notes");
        let mut l = c.next(json!({}));
        l["grants"].as_array_mut().unwrap().push(grant("app", account(&app, "use"), &["publish"]));
        super::going::founds(&mut c, &l, &app, &founding, vec![descriptor(&*K1, "App")], 100);
        let order = if first { [&who.first, &who.second] } else { [&who.second, &who.first] };
        goes(&mut c, order[0], 120);
        goes(&mut c, order[1], 140);
        c.ended.push((c.id(), "hands".into(), 2));
        c.answer(sg![who.first], "publish", 150, false);
        c.answer(sg![who.second], "publish", 150, false);
        c.write(out, name);
    }

    let title = "A member that became an owner still holds what it holds with a member that ends";
    let (mut c, _) = who.library(title, json!({}), vec![]);
    let mut l = c.next(json!({"sensitive": at_least(1, &[key(&*A), key(&who.first)])}));
    l["grants"].as_array_mut().unwrap().retain(|g| g["id"] != json!(who.first.id));
    let mut e = c.change("amend", &l, sg![A], 120);
    e.fields["removed"] = json!([nothing_kept(&who.first)]);
    let env = c.sign(&e);
    c.installed(env, &l);
    c.members.retain(|id| *id != who.first.id);
    goes(&mut c, &who.second, 140);
    c.answer(sg![who.second], "publish", 150, true);
    c.write(out, "end-beside-an-owner");
}

/// The change ends one holder, and an owner puts the other out while it waits.
fn with_who_the_change_ends(out: &mut Out) {
    let who = two();
    let rules = json!({"recovery": key(&*B), "recoveryDelay": 100});
    let title = "A change that waited leaves no grant to those who are all out";
    let (mut c, home) = who.library(title, rules, vec![descriptor(&*B, "Recovery")]);
    let mut wanted = c.next(json!({}));
    wanted["grants"].as_array_mut().unwrap().retain(|g| g["id"] != json!(who.first.id));
    let mut e = c.change("proposeRecovery", &wanted, sg![B], 80);
    e.fields["removed"] = json!([nothing_kept(&who.first)]);
    let p = c.sign(&e);
    c.accept(p.clone());
    c.receipts.push(c.receipt(&home, &p, 90));
    goes(&mut c, &who.second, 120);
    let env = c.enact(&p, 190);
    c.installed(env, &wanted);
    c.ended.push((c.id(), "hands".into(), 2));
    c.members.retain(|id| *id == home.id);
    c.answer(sg![who.second], "publish", 220, false);
    c.write(out, "end-then-change-ends-the-other");
}
