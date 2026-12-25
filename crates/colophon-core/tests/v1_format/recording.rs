//! Entries that are judged when the ordering home recorded them, beside the acts.

use super::epochs::{epoch, plain};
use super::*;

const RULE: &str = "What the law allows an entry's signers without a grant that has an end, and without a rule, it allows whenever they sign, and nobody need have recorded it. Any other entry must be allowed at the time it was issued, every rule taken to say yes, and again at the time the ordering home recorded it, as an act is: the date its signer wrote proves nothing. Until there is a receipt from within 300 seconds of its date it is held, and so it is in a library without a home.";
/// The end of the approver's grant.
const ENDS: i64 = 600;

/// K1 ends members and lets them in until [`ENDS`], and K2 ends them for good. The agent is in.
fn setup(title: &'static str, homed: bool) -> (Case, Option<Key>) {
    let mut c = Case::new(title, RULE, &A);
    let mut l = c.next(json!({"defaultLevel": "sensitive"}));
    l["levels"]["later.kind"] = json!("sensitive");
    let acts = ["member.add", "member.remove", "rekey", "later.kind", &format!("{AUD}#task.read")];
    let sensitive = |g: Value, more: Value| with(&with(&g, json!({"reach": "sensitive"})), more);
    l["grants"].as_array_mut().unwrap().extend([
        member_grant(&AGENT_K),
        sensitive(grant("until", key(&*K1), &acts), json!({"passOn": true, "expires": T0_SECONDS + ENDS})),
        sensitive(grant("lasting", key(&*K2), &["member.remove"]), json!({})),
    ]);
    let mut items = vec![agent_item(&c.id(), &AGENT_K)];
    let mut home = None;
    if homed {
        let (by, with_home, item) = c.homed(&l, json!({"serves": ["home"]}));
        items.push(item);
        (home, l) = (Some(by), with_home);
    }
    let mut e = c.change("amend", &l, sg![A], 60);
    e.keys = vec![descriptor(&*K1, "Until"), descriptor(&*K2, "Lasting")];
    e.fields["members"] = json!(items);
    let env = c.sign(&e);
    c.installed(env, &l);
    c.members.extend([AGENT_K.id.clone()].into_iter().chain(home.iter().map(|h| h.id.clone())));
    (c, home)
}
fn ends(c: &Case, signers: &[&dyn Signer], at: i64) -> Value {
    let mut e = c.act("end", "member.remove", signers, at);
    e.fields = json!({"removed": [nothing_kept(&AGENT_K)]});
    c.sign(&e)
}

pub fn cases(out: &mut Out) {
    let me = |c: &Case| (c.id(), AGENT_K.id.clone());
    let (mut c, home) = setup("An entry under a grant that ends is judged when it was recorded", true);
    let home = home.unwrap();
    // Signed in time as it says, and recorded when the grant had ended.
    for (issued, recorded) in [(590, 601), (400, 700)] {
        let env = ends(&c, sg![K1], issued);
        c.receipts.push(c.receipt(&home, &env, recorded));
        c.refuse(env, "badSignature");
    }
    // What no recording could make good waits for none.
    for (signers, issued) in [(sg![K1], 601), (sg![B], 120)] {
        c.refuse(ends(&c, signers, issued), "badSignature");
    }
    let (id, agent) = me(&c);
    // Its last second counts, and the first receipt does.
    let env = ends(&c, sg![K1], 595);
    c.receipts.extend([c.receipt(&home, &env, 610), c.receipt(&home, &env, 600)]);
    c.left(env, &id, &agent, 1);
    c.write(out, "recorded-in-time");

    let (mut c, _) = setup("A grant without an end needs no recording", true);
    let env = ends(&c, sg![K2], 590);
    let (id, agent) = me(&c);
    c.left(env, &id, &agent, 1);
    c.write(out, "recorded-not-needed");
    let (mut c, _) = setup("Beside a key that needs no grant, one that ends is not asked", false);
    let env = ends(&c, sg![K1, A], 590);
    let (id, agent) = me(&c);
    c.left(env, &id, &agent, 1);
    c.write(out, "recorded-not-needed-beside-an-owner");

    let held = "held";
    let (mut c, _) = setup("An entry under a grant that ends, which nobody recorded", true);
    c.stops = Some((ends(&c, sg![K1], 120), held));
    c.write(out, "recorded-by-nobody");
    let (mut c, _) = setup("An entry under a grant that ends, in a library without a home", false);
    c.stops = Some((ends(&c, sg![K1], 120), held));
    c.write(out, "recorded-without-a-home");
    let (mut c, home) = setup("An entry recorded too late to say when it was signed", true);
    let env = ends(&c, sg![K1], 120);
    c.receipts.push(c.receipt(home.as_ref().unwrap(), &env, 421));
    c.stops = Some((env, held));
    c.write(out, "recorded-too-late");

    // Whoever is let in is held by the grant as it was when the home recorded it.
    let (mut c, home) = setup("A member let in under a grant that ends", true);
    let home = home.unwrap();
    let (late, late_agree) = (derived("v1/late"), derived("v1/late/agreement"));
    let lets_in = |c: &Case, at: i64| {
        let terms = json!({"services": [{"audience": AUD, "purposes": ["task.read"]}], "expires": ts(600)});
        let mut e = c.act("admit", "member.add", sg![K1], at);
        e.fields["members"] = json!([asks(&c.id(), &late, &late_agree, terms)]);
        c.sign(&e)
    };
    let env = lets_in(&c, 500);
    c.receipts.push(c.receipt(&home, &env, 601));
    c.refuse(env, "badSignature");
    let env = lets_in(&c, 510);
    c.receipts.push(c.receipt(&home, &env, 590));
    c.admitted(env, &late);
    c.write(out, "recorded-admission");

    // Under a law that waits its grant comes by a change of law, so this waits for no recording.
    let (mut c, _) = setup("A member let in where its grant can't join the law", true);
    let slow = c.next(json!({"amendDelay": 100}));
    c.amend(&slow, sg![A], 100);
    c.refuse(lets_in(&c, 500), "malformed");
    c.write(out, "recorded-admission-under-a-wait");

    // The other kinds of entry, and one of a later version.
    let (mut c, home) = setup("Every kind of entry is judged when it was recorded", true);
    let home = home.unwrap();
    let later = |c: &Case, at: i64| plain(c, "later.kind", json!({"later": true}), sg![K1], at);
    for env in [later(&c, 590), plain(&c, "rekey", json!({"epochs": [epoch(&c, 2)]}), sg![K1], 590)] {
        c.receipts.push(c.receipt(&home, &env, 601));
        c.refuse(env, "badSignature");
    }
    let env = later(&c, 120);
    c.receipts.push(c.receipt(&home, &env, 121));
    c.stops = Some((env, "newerFormat"));
    c.write(out, "recorded-other-kinds");
    let (mut c, _) = setup("A later kind of entry that nobody recorded", true);
    c.stops = Some((later(&c, 120), held));
    c.write(out, "recorded-later-kind-by-nobody");
}
