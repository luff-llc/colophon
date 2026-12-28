//! Forks: two valid entries at one place, and what decides which of them stands.

use super::epochs::plain;
use super::*;

const SETTLE: &str = "A fork is two valid entries at one place that nothing else decides. The law settles it: settle, written after the last entry of the side to go on with, names that side's entry at the forked place. It takes effect at once, raises the revision and ends whatever waits.";
const WHO: &str = "Whoever settles a fork could change the law at three points: before the fork, where the settle is written, and at the end of every line held on the other sides. A key that came after the fork, or that any side has taken out, does not choose between the sides.";
const ALONE: &str = "What someone signs for itself alone, a member that ends its own sessions or a holder that leaves, gives way to an entry judged by the law at the same place, unless an entry signed under the law follows it. Of two such entries the earlier stands.";

impl Case {
    /// The side goes on with one more change of law, which changes who may do what is sensitive.
    fn goes(&mut self, sensitive: Value, signers: &[&dyn Signer], at: i64) {
        let l = self.next(json!({"sensitive": sensitive}));
        self.amend(&l, signers, at);
    }
    /// `settle` after the last entry, keeping this side's entry at `seq`.
    pub(super) fn settling<'a>(&self, seq: usize, signers: &[&'a dyn Signer], at: i64) -> Entry<'a> {
        let digest = sha(&body_of(&self.chain.envs[seq - 1]));
        Entry { fields: json!({"kept": {"seq": seq, "digest": digest}}), ..self.act("settle", "law.settle", signers, at) }
    }
    fn settle(&mut self, seq: usize, signers: &[&dyn Signer], at: i64) {
        let env = self.sign(&self.settling(seq, signers, at));
        let same = self.law.clone();
        self.installed(env, &same);
    }
    /// The other sides are held too, and do not stand.
    pub(super) fn beside(mut self, others: &[&Case]) -> Case {
        for env in others.iter().flat_map(|side| &side.chain.envs) {
            if !self.chain.envs.contains(env) && !self.unjudged.contains(env) {
                self.unjudged.push(env.clone());
            }
        }
        self
    }
    /// The history ends here: every side is held and none stands.
    pub(super) fn forks(self, sides: &[&Case], out: &mut Out, name: &str) {
        let mut c = self.beside(sides);
        c.stops = c.unjudged.pop().map(|env| (env, "fork"));
        c.write(out, name);
    }
    fn head_at(&self, home: &Key, seq: usize, at: i64) -> Value {
        json!({"protocol": "colophon/head/5", "account": self.id(),
               "authority": {"seq": seq, "digest": sha(&body_of(&self.chain.envs[seq - 1]))},
               "issued": ts(at), "by": home.id})
    }
}

pub fn cases(out: &mut Out) {
    settled(out);
    who_settles(out);
    what_it_names(out);
    while_changes_wait(out);
    forks_in_a_side(out);
    heads_first(out);
    for_itself_alone(out);
    many_sides(out);
    either_owner_alone(out);
}

/// So many entries at one place that nobody settles it.
fn many_sides(out: &mut Out) {
    const MANY: &str = "Among more than 64 entries at one place no settle counts, only heads: a history costs no more to read than it is long.";
    for (sides, title, name) in [
        (64, "A fork of 64 sides is settled", "fork-of-64-sides"),
        (65, "A fork of 65 sides is not", "fork-of-65-sides"),
    ] {
        let c = Case::new(title, MANY, &A);
        let mut each: Vec<Case> = (0..sides)
            .map(|n| {
                let mut side = c.clone();
                side.goes(key(&*A), sg![A], 60 + n);
                side
            })
            .collect();
        each[0].settle(2, sg![A], 200);
        if sides == 64 {
            let others: Vec<&Case> = each[1..].iter().collect();
            each[0].clone().beside(&others).write(out, name);
        } else {
            c.forks(&each.iter().collect::<Vec<_>>(), out, name);
        }
    }
}

/// Two owners, each of whom may change the law alone, take each other out.
fn either_owner_alone(out: &mut Out) {
    const EITHER: &str = "Where one key may change the law alone, one that was taken out can still sign an entry at the place where it was. No settle decides between the two, for each side has taken out who would sign it on the other. The heads of the homes do: nothing else says which came first.";
    let setup = |title| {
        let mut c = Case::new(title, EITHER, &A);
        let home = c.home(&A, 50);
        let l = c.next(json!({"amend": at_least(1, &[key(&*A), key(&*B)])}));
        c.amend_with(&l, vec![descriptor(&*B, "Second")], sg![A], 60);
        let (mut one, mut other) = (c.clone(), c.clone());
        one.goes(key(&*A), sg![A], 70);
        other.goes(key(&*B), sg![B], 65);
        (c, one, other, home)
    };
    let (c, mut one, mut other, _) = setup("Two owners took each other out, and no home says which came first");
    one.settle(4, sg![A], 90);
    other.settle(4, sg![B], 90);
    c.forks(&[&one, &other], out, "fork-by-a-removed-owner");
    let (_, mut one, other, home) = setup("The home went on from the first of the two");
    one.heads.push(envelope(&one.head_at(&home, 4, 80), &home));
    one.beside(&[&other]).write(out, "fork-by-a-removed-owner-with-a-head");
}

/// Any two of three owners change the law. The fork comes at the third place, on two sides of two
/// entries each.
fn owners(title: &'static str, rule: &'static str) -> (Case, Case, Case) {
    let mut c = Case::new(title, rule, &A);
    let l = law(at_least(2, &[key(&*A), key(&*B), key(&*K1)]));
    c.amend_with(&l, vec![descriptor(&*B, "Second"), descriptor(&*K1, "Third")], sg![A], 60);
    let (mut one, mut other) = (c.clone(), c.clone());
    one.goes(key(&*A), sg![A, B], 70);
    one.goes(key(&*B), sg![A, B], 80);
    other.goes(key(&*B), sg![A, K1], 75);
    other.goes(key(&*K1), sg![A, K1], 85);
    (c, one, other)
}

fn settled(out: &mut Out) {
    let (c, one, other) = owners("A fork that nobody settled", SETTLE);
    c.forks(&[&one, &other], out, "fork-open");

    let (_, mut one, other) = owners("A fork settled on one side", SETTLE);
    one.settle(3, sg![A, B], 90);
    one.goes(key(&*A), sg![B, K1], 100);
    one.beside(&[&other]).write(out, "fork-settled");

    let (_, one, mut other) = owners("The same fork settled on the other side", SETTLE);
    other.settle(3, sg![B, K1], 90);
    other.beside(&[&one]).write(out, "fork-settled-on-the-other-side");

    let (c, mut one, mut other) = owners("A fork settled on both sides", "Where both sides hold a valid settle nothing says which is right, and the history ends before the fork.");
    one.settle(3, sg![A, B], 90);
    other.settle(3, sg![A, K1], 95);
    c.forks(&[&one, &other], out, "fork-settled-on-both-sides");

    let (_, mut one, other) = owners("Two settlements at one place", "A settle is an entry like any other: two at one place are a fork of their own, which a further settle ends.");
    let kept = one.clone();
    let mut again = kept.clone();
    one.settle(3, sg![A, B], 90);
    again.settle(3, sg![B, K1], 91);
    kept.beside(&[&other]).forks(&[&one, &again], out, "fork-in-the-settlement");
    one.settle(5, sg![A, B], 95);
    one.beside(&[&other, &again]).write(out, "fork-in-the-settlement-settled");
}

fn who_settles(out: &mut Out) {
    let (c, mut one, other) = owners("A fork settled by too few", WHO);
    one.accept(one.sign(&one.settling(3, sg![A], 90)));
    c.forks(&[&one, &other], out, "fork-settled-by-too-few");

    // K2 comes with the kept side, which then asks for K2 and one more.
    let (c, mut one, other) = owners("A key that came after the fork", WHO);
    let l = law(at_least(2, &[key(&*A), key(&*B), key(&*K2)]));
    one.amend_with(&l, vec![descriptor(&*K2, "Later")], sg![A, B], 88);
    let mut both = one.clone();
    one.settle(3, sg![A, K2], 90);
    c.clone().forks(&[&one, &other], out, "fork-settled-by-a-later-key");
    // K1 went as K2 came.
    let mut gone = both.clone();
    gone.accept(gone.sign(&gone.settling(3, sg![A, K1], 90)));
    c.forks(&[&gone, &other], out, "fork-settled-by-a-key-its-side-ended");
    both.settle(3, sg![A, B], 90);
    both.beside(&[&other]).write(out, "fork-settled-by-keys-that-stayed");

    let (c, mut one, mut other) = owners("A key that another side has taken out", WHO);
    let l = law(at_least(2, &[key(&*A), key(&*B)]));
    other.amend(&l, sg![A, B], 88);
    let mut both = one.clone();
    one.settle(3, sg![A, K1], 90);
    c.forks(&[&one, &other], out, "fork-settled-by-a-key-another-side-ended");
    both.settle(3, sg![A, B], 90);
    both.beside(&[&other]).write(out, "fork-settled-by-keys-every-side-has");

    // The library's first key is gone before the fork.
    let replaced = |title| {
        let mut c = Case::new(title, "The law before the fork says who settles it, never the library's first keys.", &A);
        c.amend_with(&law(key(&*B)), vec![descriptor(&*B, "New owner")], sg![A], 60);
        let (mut one, mut other) = (c.clone(), c.clone());
        one.goes(key(&*K1), sg![B], 70);
        other.goes(key(&*K2), sg![B], 75);
        (c, one, other)
    };
    let (c, mut one, other) = replaced("The first key settles nothing once it is replaced");
    one.accept(one.sign(&one.settling(3, sg![A], 90)));
    c.forks(&[&one, &other], out, "fork-settled-by-the-first-key");
    let (_, mut one, other) = replaced("The key that replaced the first settles the fork");
    one.settle(3, sg![B], 90);
    one.beside(&[&other]).write(out, "fork-after-the-first-key");

    // One side replaces the only owner. Neither key alone chooses, and both together do.
    let sole = |title| {
        let c = Case::new(title, WHO, &A);
        let (mut one, mut other) = (c.clone(), c.clone());
        one.amend_with(&law(key(&*B)), vec![descriptor(&*B, "New owner")], sg![A], 60);
        other.goes(key(&*A), sg![A], 70);
        (c, one, other)
    };
    let (c, mut one, other) = sole("The new owner alone does not settle the fork it came with");
    one.settle(2, sg![B], 90);
    c.forks(&[&one, &other], out, "fork-settled-by-the-new-owner");
    let (c, one, mut other) = sole("The old owner alone does not undo its replacement");
    other.settle(2, sg![A], 90);
    c.forks(&[&one, &other], out, "fork-settled-by-the-old-owner");
    let (_, mut one, other) = sole("The old owner and the new one settle the fork");
    one.settle(2, sg![A, B], 90);
    one.beside(&[&other]).write(out, "fork-settled-by-both-owners");
}

fn what_it_names(out: &mut Out) {
    // The entry it keeps is the other side's.
    let (c, mut one, other) = owners("A settle that names the other side's entry", "A settle names an entry of the line it stands in.");
    let mut e = one.settling(3, sg![A, B], 90);
    e.fields = other.settling(3, sg![A, B], 90).fields;
    let env = one.sign(&e);
    one.accept(env);
    c.forks(&[&one, &other], out, "fork-settled-for-the-other-side");

    let (c, mut one, other) = owners("A settle that names another place", "A settle speaks for the place it names, and no other fork.");
    one.settle(4, sg![A, B], 90);
    c.forks(&[&one, &other], out, "fork-settled-at-another-place");

    const FORM: &str = "A settle has the fields of a vote and kept, a place after the first and the digest of this history's entry there. Its statement is the act law.settle, which no other operation may state. It brings no keys. Where no other side is held it changes nothing but the revision.";
    let (_, mut one, _) = owners("What a settle holds", FORM);
    type Edit = Box<dyn Fn(&mut Entry)>;
    let kept = one.settling(3, sg![A, B], 90).fields["kept"].clone();
    let first = sha(&body_of(&one.chain.envs[0]));
    let edits: Vec<(Edit, &str)> = vec![
        (Box::new(|e| e.fields["kept"]["seq"] = json!(4)), "malformed"),
        (Box::new(|e| e.fields["kept"]["seq"] = json!(9)), "malformed"),
        (Box::new(|e| e.fields["kept"]["seq"] = json!("3")), "malformed"),
        (Box::new(move |e| e.fields["kept"] = json!({"seq": 1, "digest": first})), "malformed"),
        (Box::new(|e| e.fields["kept"]["digest"] = json!("0".repeat(64))), "malformed"),
        (Box::new(|e| e.fields["kept"]["note"] = json!("more")), "malformed"),
        (Box::new(|e| { e.fields["kept"].as_object_mut().unwrap().remove("seq"); }), "malformed"),
        (Box::new(|e| e.fields["kept"] = json!([])), "malformed"),
        (Box::new(|e| e.statement["act"] = json!("cancel")), "malformed"),
        (Box::new(|e| e.statement["act"] = json!("settle")), "malformed"),
        (Box::new(|e| e.keys = vec![descriptor(&*K2, "More")]), "malformed"),
        (Box::new(|e| e.edit = Box::new(|body| body["revision"] = json!(2))), "malformed"),
        (Box::new(|e| e.statement["seen"] = json!([])), "malformed"),
        (Box::new(|e| e.statement["seen"][0]["revision"] = json!(2)), "malformed"),
        (Box::new(|e| e.signers.truncate(1)), "badSignature"),
    ];
    for (edit, code) in edits {
        let mut e = one.settling(3, sg![A, B], 90);
        edit(&mut e);
        let env = one.sign(&e);
        one.refuse(env, code);
    }
    let mut e = one.act("act", "law.settle", sg![A, B], 90);
    one.refuse(one.sign(&e), "malformed");
    e.operation = "cancel";
    one.refuse(one.sign(&e), "malformed");
    e.operation = "act";
    e.fields = json!({"kept": kept});
    e.statement["act"] = json!("note");
    one.refuse(one.sign(&e), "malformed");
    one.settle(3, sg![A, B], 90);
    one.write(out, "settle");

    let mut c = Case::new("A settle where there is no fork", "A settle ends every wait, a recovery's too, as a cancellation does.", &A);
    let home = c.home(&A, 10);
    let l = c.next(json!({"recovery": key(&*B), "recoveryDelay": 200}));
    c.amend_with(&l, vec![descriptor(&*B, "Recovery")], sg![A], 60);
    let wanted = c.next(json!({"amend": key(&*B)}));
    let p = c.propose("proposeRecovery", &wanted, sg![B], 80);
    c.receipts.push(c.receipt(&home, &p, 81));
    c.settle(3, sg![A], 90);
    c.refuse(c.enact(&p, 281), "malformed");
    c.write(out, "settle-ends-a-recovery");

    // Its signers are judged by the law before the entry it keeps, whether or not there is a fork.
    let mut c = Case::new("A settle of an entry from before the signer's time", WHO, &A);
    c.amend_with(&law(key(&*B)), vec![descriptor(&*B, "New owner")], sg![A], 60);
    c.goes(key(&*K1), sg![B], 70);
    c.refuse(c.sign(&c.settling(2, sg![B], 80)), "badSignature");
    c.refuse(c.sign(&c.settling(3, sg![A], 80)), "badSignature");
    c.settle(3, sg![B], 80);
    c.settle(2, sg![A, B], 90);
    c.write(out, "settle-of-an-earlier-entry");

    let mut c = Case::new("A 1.0 library has no transitions", "The kinds activate, vetoed and final are of libraries founded before 1.0. Here a change waits as a proposal, and a fork is settled by the law.", &A);
    for kind in ["activate", "vetoed", "final"] {
        let env = plain(&c, kind, json!({"transition": "AA==", "receipts": []}), sg![A], 60);
        c.refuse(env, "malformed");
    }
    c.write(out, "no-transitions");
}

/// Two changes wait at once on the two sides of a fork, in a law where every change waits.
fn while_changes_wait(out: &mut Out) {
    let setup = |title| {
        let mut c = Case::new(title, "A stopped library cannot wait for its home, so a settle takes effect at once in a law whose changes wait. The proposals of the side it keeps end with it, and are made again.", &A);
        let home = c.home(&A, 10);
        let l = c.next(json!({"use": key(&*A), "sensitive": key(&*A), "amend": key(&*A), "amendDelay": 100,
                              "veto": key(&*B)}));
        c.amend_with(&l, vec![descriptor(&*B, "Watcher")], sg![A], 60);
        let (mut one, mut other) = (c.clone(), c.clone());
        let wanted = one.next(json!({"sensitive": key(&*B)}));
        let p = one.propose("propose", &wanted, sg![A], 120);
        one.receipts.push(one.receipt(&home, &p, 130));
        let l = other.next(json!({"use": key(&*B)}));
        other.propose("propose", &l, sg![A], 125);
        (c, one, other, p)
    };
    let (c, one, other, _) = setup("Two proposals at one place");
    c.forks(&[&one, &other], out, "fork-while-changes-wait");
    let (_, mut one, other, p) = setup("A fork settled where changes wait");
    // Who may cancel a change does not settle a fork.
    one.refuse(one.sign(&one.settling(4, sg![B], 140)), "badSignature");
    one.settle(4, sg![A], 140);
    let late = one.enact(&p, 300);
    one.refuse(late, "malformed");
    one.beside(&[&other]).write(out, "fork-settled-while-changes-wait");
}

/// A fork after a fork, and one that lies further back.
fn forks_in_a_side(out: &mut Out) {
    const EACH: &str = "Each fork is settled at its own place, by a settle that names it. A settle of the earlier one may stand on one side of the later, and the other way round.";
    let setup = |title| {
        let (_, one, other) = owners(title, EACH);
        let mut third = Case { chain: Chain { envs: one.chain.envs[..3].to_vec() }, ..one.clone() };
        third.law = install(&{
            let mut before = one.law.clone();
            before["revision"] = json!(1);
            before
        }, &with(&one.law, json!({"sensitive": key(&*A)})));
        let base = third.clone();
        third.goes(key(&*K1), sg![B, K1], 82);
        (base, one, third, other)
    };
    let (base, mut one, third, other) = setup("The earlier of two forks is settled");
    one.settle(3, sg![A, B], 90);
    base.beside(&[&other]).forks(&[&one, &third], out, "fork-then-another");
    let (_, mut one, third, other) = setup("Both forks are settled");
    one.settle(4, sg![A, B], 90);
    one.settle(3, sg![A, B], 95);
    one.beside(&[&third, &other]).write(out, "fork-then-another-settled");
    let (base, mut one, mut third, other) = setup("Each side of the later fork settles the earlier");
    one.settle(3, sg![A, B], 90);
    third.settle(3, sg![A, K1], 91);
    base.beside(&[&other]).forks(&[&one, &third], out, "fork-settled-twice-on-one-side");

    // An old fork: entries and changes of keys lie between it and the settle.
    let (_, mut one, other) = owners("A fork that lies further back", SETTLE);
    for at in 0..5 {
        let same = one.law.clone();
        one.amend(&same, sg![A, B], 100 + at);
    }
    one.settle(3, sg![A, B], 200);
    one.beside(&[&other]).write(out, "fork-further-back");
}

fn heads_first(out: &mut Out) {
    const HEADS: &str = "The heads of the homes decide first. The side that headQuorum homes signed heads over stands where no home signed one over the other, whoever settled what. A head counts when its fields are those of a head, it names this library, and a home that is in at the entry it covers signed it.";
    let setup = |title, quorum: i64| {
        let mut c = Case::founded(title, HEADS, &A, &["approve", "control"],
            Kr { policy: Some(policy_with(&[("headQuorum", json!(quorum))])), ..Kr::default() });
        let home = c.home(&A, 10);
        let l = c.next(json!({"use": key(&*A), "sensitive": key(&*A), "amend": key(&*A)}));
        c.amend(&l, sg![A], 60);
        let (mut one, mut other) = (c.clone(), c.clone());
        one.goes(key(&*B), sg![A], 70);
        one.goes(key(&*K1), sg![A], 80);
        other.goes(key(&*K2), sg![A], 75);
        (c, one, other, home)
    };
    let (_, mut one, mut other, home) = setup("A fork that the home's head decides", 1);
    one.heads.push(envelope(&one.head_at(&home, 5, 90), &home));
    other.settle(4, sg![A], 95);
    one.beside(&[&other]).write(out, "fork-decided-by-a-head");

    let (mut c, one, mut other, home) = setup("A home that signed heads over both sides decides nothing", 1);
    c.heads = vec![envelope(&one.head_at(&home, 5, 90), &home), envelope(&other.head_at(&home, 4, 91), &home)];
    c.clone().forks(&[&one, &other], out, "fork-with-heads-on-both-sides");
    c.title = "The law settles what the heads leave open";
    other.settle(4, sg![A], 95);
    other.heads = c.heads.clone();
    other.title = c.title;
    other.beside(&[&one]).write(out, "fork-with-heads-on-both-sides-settled");

    let (mut c, one, other, home) = setup("One head where the law asks for two", 2);
    c.heads.push(envelope(&one.head_at(&home, 5, 90), &home));
    c.forks(&[&one, &other], out, "fork-with-too-few-heads");

    let (mut c, one, other, home) = setup("Heads that do not count", 1);
    let head = one.head_at(&home, 5, 90);
    let mut unknown = head.clone();
    unknown["authority"]["digest"] = json!("0".repeat(64));
    let mut displaced = head.clone();
    displaced["authority"]["seq"] = json!(6);
    let mut wider = head.clone();
    wider["authority"]["note"] = json!("more");
    c.heads = vec![
        envelope(&head, &A),
        envelope(&with(&head, json!({"by": A.id})), &A),
        envelope(&with(&head, json!({"by": derived("v1/other-home").id})), &derived("v1/other-home")),
        envelope(&with(&head, json!({"account": "0".repeat(64)})), &home),
        envelope(&with(&head, json!({"note": "more"})), &home),
        envelope(&with(&head, json!({"protocol": "colophon/head/6"})), &home),
        envelope(&unknown, &home),
        envelope(&displaced, &home),
        envelope(&wider, &home),
        // Over what both sides share.
        envelope(&one.head_at(&home, 3, 90), &home),
    ];
    c.forks(&[&one, &other], out, "fork-with-heads-that-do-not-count");
}

fn for_itself_alone(out: &mut Out) {
    let sessions = |c: &Case, member: &dyn Signer, by: &dyn Signer, at| {
        plain(c, "endSessions", json!({"member": member.id()}), &[by], at)
    };
    // The agent is a member. K1 only uses the library.
    let setup = |title, rule| {
        let mut c = Case::new(title, rule, &A);
        let mut l = c.next(json!({"use": at_least(1, &[key(&*A), key(&*K1)]), "sensitive": key(&*A), "amend": key(&*A),
                                  "defaultLevel": "sensitive", "levels": {}}));
        l["grants"].as_array_mut().unwrap().push(member_grant(&AGENT_K));
        let mut e = c.change("amend", &l, sg![A], 60);
        e.keys = vec![descriptor(&*K1, "User")];
        e.fields["members"] = json!([agent_item(&c.id(), &AGENT_K)]);
        let env = c.sign(&e);
        c.installed(env, &l);
        c.members.push(AGENT_K.id.clone());
        c
    };
    let one_more = |c: &Case, env: Value| {
        let mut side = c.clone();
        side.accept(env);
        side
    };

    let mut c = setup("Who ends whose sessions", "endSessions names a member that is in. A member signs it for itself with its own key alone; for any member it takes signers the law lets do it.");
    for (env, code) in [
        (sessions(&c, &*A, &*AGENT_K, 70), "malformed"),
        (sessions(&c, &*K2, &*A, 70), "malformed"),
        (sessions(&c, &*AGENT_K, &*K2, 70), "badSignature"),
        (sessions(&c, &*AGENT_K, &*K1, 70), "badSignature"),
        (plain(&c, "endSessions", json!({"member": AGENT_K.id, "note": "more"}), sg![AGENT_K], 70), "malformed"),
        (plain(&c, "endSessions", json!({}), sg![AGENT_K], 70), "malformed"),
        (plain(&c, "endSessions", json!({"member": AGENT_K.id}), sg![AGENT_K, A], 70), "badSignature"),
    ] {
        c.refuse(env, code);
    }
    c.accept(sessions(&c, &*AGENT_K, &*AGENT_K, 71));
    c.accept(sessions(&c, &*AGENT_K, &*A, 72));
    c.write(out, "end-sessions");

    let c = setup("A member ends its sessions beside a change of law", ALONE);
    let own = one_more(&c, sessions(&c, &*AGENT_K, &*AGENT_K, 65));
    let mut changed = c.clone();
    changed.goes(key(&*B), sg![A], 70);
    // Its own entries after it do not make it stand.
    let more = one_more(&own, sessions(&own, &*AGENT_K, &*AGENT_K, 66));
    changed.beside(&[&more]).write(out, "end-sessions-beside-a-change");

    let mut followed = own.clone();
    followed.title = "The law went on after a member ended its sessions";
    followed.goes(key(&*B), sg![A], 70);
    let mut changed = c.clone();
    changed.goes(key(&*K2), sg![A], 75);
    let mut c2 = c.clone();
    c2.title = followed.title;
    c2.forks(&[&followed, &changed], out, "end-sessions-followed-beside-a-change");
    followed.settle(3, sg![A], 90);
    followed.title = "A fork kept with the sessions a member ended";
    followed.beside(&[&changed]).write(out, "end-sessions-followed-and-settled");

    let c = setup("A member ends its sessions twice at one place", ALONE);
    let first = one_more(&c, sessions(&c, &*AGENT_K, &*AGENT_K, 65));
    let second = one_more(&c, sessions(&c, &*AGENT_K, &*AGENT_K, 66));
    first.beside(&[&second]).write(out, "end-sessions-twice");

    let c = setup("The law ends a member's sessions beside a change of law", "Signers the law lets end the sessions of members are judged by the law, so their entry does not give way.");
    let ended = one_more(&c, sessions(&c, &*AGENT_K, &*A, 65));
    let mut changed = c.clone();
    changed.goes(key(&*B), sg![A], 70);
    c.forks(&[&ended, &changed], out, "end-sessions-by-the-law-beside-a-change");

    let c = setup("A member leaves beside a change of law", ALONE);
    let me = c.id();
    let mut e = c.leave(&me, &AGENT_K.id, 1, &[(&me, 1)], sg![AGENT_K], 65);
    e.fields = json!({"removed": [nothing_kept(&AGENT_K)]});
    let left = one_more(&c, c.sign(&e));
    let mut changed = c.clone();
    changed.goes(key(&*B), sg![A], 70);
    changed.beside(&[&left]).write(out, "leave-beside-a-change");

    // An enactment is judged by the law too: whoever signed the proposal could change it.
    let mut c = Case::new("A member ends its sessions beside an enactment", ALONE, &A);
    let home = c.home(&A, 10);
    let mut l = c.next(json!({"use": key(&*A), "sensitive": key(&*A), "amend": key(&*A), "amendDelay": 100}));
    l["grants"].as_array_mut().unwrap().push(member_grant(&AGENT_K));
    let mut e = c.change("amend", &l, sg![A], 60);
    e.fields["members"] = json!([agent_item(&c.id(), &AGENT_K)]);
    let env = c.sign(&e);
    c.installed(env, &l);
    c.members.push(AGENT_K.id.clone());
    let wanted = c.next(json!({"sensitive": key(&*B)}));
    let p = c.propose("propose", &wanted, sg![A], 120);
    c.receipts.push(c.receipt(&home, &p, 120));
    let own = one_more(&c, sessions(&c, &*AGENT_K, &*AGENT_K, 220));
    let env = c.enact(&p, 220);
    c.installed(env, &wanted);
    c.beside(&[&own]).write(out, "end-sessions-beside-an-enactment");

    // Two changes wait, the later one took effect, and then somebody enacts the earlier one there.
    for (name, title, go_on) in [
        ("enactment-that-was-built-on", "Something signed follows an enactment, and somebody enacts another change in its place", true),
        ("enactment-of-either", "Two changes are enacted at one place", false),
    ] {
        let rule = "Of two enactments at one place, one that an entry signed under the law follows stands. So nobody, for nobody signs one, puts another in its place once something was built on it. Until then the earlier stands.";
        let mut c = Case::new(title, rule, &A);
        let home = c.home(&A, 10);
        let l = c.next(json!({"use": key(&*A), "sensitive": key(&*A), "amend": key(&*A), "amendDelay": 100}));
        c.amend(&l, sg![A], 60);
        let changes = [(key(&*B), 120), (at_least(1, &[key(&*A), key(&*B)]), 130)].map(|(to, at)| {
            let wanted = c.next(json!({"sensitive": to}));
            let p = c.propose("propose", &wanted, sg![A], at);
            c.receipts.push(c.receipt(&home, &p, at));
            (p, wanted, at + 100)
        });
        let mut sides = changes.map(|(p, wanted, due)| {
            let mut side = c.clone();
            let env = side.enact(&p, due);
            side.installed(env, &wanted);
            side
        });
        if go_on {
            let act = sides[1].sign(&sides[1].act("act", "publish", sg![A], 240));
            sides[1].receipts.push(sides[1].receipt(&home, &act, 240));
            sides[1].accept(act);
        }
        let [earlier, later] = sides;
        let (stands, other) = if go_on { (later, earlier) } else { (earlier, later) };
        stands.beside(&[&other]).write(out, name);
    }
}
