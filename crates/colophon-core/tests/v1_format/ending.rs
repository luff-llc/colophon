//! `end`: members ended by signers the law lets do that, without a change of law.

use super::*;

const RULE: &str = "Whoever the law permits member.remove ends members with the operation end, alone and at once, even where a change of law needs more owners or a wait. A law that does not list the act keeps it for the amend level. Each member's own grant ends, and every other grant of the library's law that nobody else holds; a grant it holds with others stays. A change signed before gives it nothing when it takes effect, under any grant only it holds. removed names exactly everyone who ends. The law, its revision and whatever waits stay.";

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

fn end<'a>(c: &Case, removed: Value, signers: &[&'a dyn Signer], at: i64) -> Entry<'a> {
    Entry { fields: json!({"removed": removed}), ..c.act("end", "member.remove", signers, at) }
}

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
        (Box::new(|e| e.operation = "admit"), "malformed"),
        (Box::new(|e| e.keys = vec![descriptor(&*K2, "More")]), "malformed"),
        (Box::new(|e| e.fields = json!({})), "malformed"),
        (Box::new(|e| e.fields = json!({"removed": []})), "malformed"),
        (Box::new(|e| e.fields = json!({"removed": [nothing_kept(&K1)]})), "malformed"),
        (Box::new(|e| e.fields = json!({"removed": [nothing_kept(&home)]})), "malformed"),
        (Box::new(|e| e.fields = json!({"removed": [nothing_kept(&AGENT_K), nothing_kept(&AGENT_K)]})), "malformed"),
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
}
