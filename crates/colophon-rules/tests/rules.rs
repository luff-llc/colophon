//! What a rule answers, and that nothing about the machine changes it.

use colophon_rules::{
    allows, check, Question, FUNCTIONS, MAX_DEPTH, MAX_NAME, MAX_SETTINGS, MAX_SOURCE, MAX_TOKENS,
    NOT_HERE,
};
use serde_json::{json, Value};

fn says(source: &str, settings: &Value) -> Option<bool> {
    let question = Question {
        act: "notes.write",
        account: "a1",
        at: 0,
    };
    allows(source, settings, &question)
}
fn when(condition: &str) -> String {
    format!("permit(principal, action, resource) when {{ {condition} }};")
}

#[test]
fn every_case_answers_as_written() {
    answer_as_written(include_str!("../conformance/cedar-4.json"), 35);
}

/// Rules made at random, which conformance/1.0/second answers with an engine of its own.
#[test]
fn every_rule_made_at_random_answers_as_written() {
    answer_as_written(include_str!("../conformance/cedar-4-second.json"), 300);
}

fn answer_as_written(cases: &str, more_than: usize) {
    let file: Value = serde_json::from_str(cases).expect("cases read");
    let cases = file["cases"].as_array().expect("cases");
    assert!(cases.len() > more_than);
    for c in cases {
        let text = |f: &str| c[f].as_str().expect("text");
        let question = Question {
            act: text("act"),
            account: text("account"),
            at: c["at"].as_u64().expect("a time"),
        };
        let got = match allows(text("source"), &c["settings"], &question) {
            Some(true) => "yes",
            Some(false) => "no",
            None => "unknown",
        };
        assert_eq!(got, text("says"), "{c}");
        if got == "yes" {
            check(text("source")).expect("a rule that says yes can");
        }
        if got == "unknown" {
            // for its source, or else only for what it was asked
            let why = check(text("source"));
            assert!(why.is_err() || says(text("source"), &json!({})).is_some(), "{c}");
        }
    }
}

/// Sources as deep as the limits let them be, in every way Cedar nests.
fn deepest() -> Vec<String> {
    let nest = |open: &str, middle: &str, close: &str, n: usize| {
        when(&format!("{}{middle}{}", open.repeat(n), close.repeat(n)))
    };
    vec![
        nest("1+", "1 > 0", "", 240),
        nest("true && ", "true", "", 160),
        nest("if true then true else ", "true", "", 95),
        nest("if ", "true", " then true else false", 80),
        nest("(", "true", ")", 14),
        nest("(1+", "1", ")", 14).replace("}", " > 0 }"),
        nest("(if true then ", "true", " else false)", 14),
        when(&format!("[{}1].contains(1)", "1,".repeat(200))),
        when(&format!("{}1{} != 1", "{a:".repeat(14), "}".repeat(14))),
        format!(
            "permit(principal, action, resource){};",
            " when{true}".repeat(100)
        ),
    ]
}

#[test]
fn the_deepest_rules_answer_the_same_on_any_stack() {
    let answers = |stack: usize| -> Vec<Option<bool>> {
        std::thread::Builder::new()
            .stack_size(stack)
            .spawn(|| deepest().iter().map(|s| says(s, &json!({}))).collect())
            .expect("a thread")
            .join()
            .expect("no overflow")
    };
    for s in deepest() {
        check(&s).unwrap_or_else(|e| panic!("{e}: {s}"));
    }
    assert_eq!(answers(256 * 1024), vec![Some(true); deepest().len()]);
    assert_eq!(answers(64 * 1024 * 1024), vec![Some(true); deepest().len()]);
}

#[test]
fn past_its_limit_a_size_has_no_answer() {
    let yes = when("true");
    let padded = |n: usize| format!("{yes}{}", " ".repeat(n - yes.len()));
    assert_eq!(says(&padded(MAX_SOURCE), &json!({})), Some(true));
    assert_eq!(says(&padded(MAX_SOURCE + 1), &json!({})), None);
    let sized = |n: usize| json!({ "s": "x".repeat(n - 8) });
    assert_eq!(sized(MAX_SETTINGS).to_string().len(), MAX_SETTINGS);
    assert_eq!(says(&yes, &sized(MAX_SETTINGS)), Some(true));
    assert_eq!(says(&yes, &sized(MAX_SETTINGS + 1)), None);
}

/// The cases use every function a rule has, and show that it has none of the rest.
#[test]
fn the_cases_cover_the_part_of_cedar_a_rule_may_use() {
    let cases = include_str!("../conformance/cedar-4.json");
    for name in FUNCTIONS {
        assert!(cases.contains(&format!("{name}(")), "{name}");
    }
    for word in NOT_HERE {
        let source = match word {
            "is" => when("principal is Account"),
            "like" => when(r#"context.act like "*""#),
            "?" => "permit(principal == ?principal, action, resource);".to_owned(),
            _ => format!("{word}a(\"b\")\n{}", when("true")),
        };
        // Cedar itself reads it.
        assert!(source.parse::<cedar_policy::PolicySet>().is_ok(), "{source}");
        assert_eq!(says(&source, &json!({})), None, "{source}");
        assert!(check(&source).is_err());
    }
}

/// The 1.0 format says what this engine may read, and every limit.
#[test]
fn the_format_lists_what_a_rule_may_use() {
    let format: Value =
        serde_json::from_str(include_str!("../../../conformance/1.0/format.json")).expect("the format");
    let listed = &format["ruleEngines"]["cedar/4"];
    assert_eq!(listed["functions"], json!(FUNCTIONS));
    assert_eq!(listed["notHere"], json!(NOT_HERE));
    // Each form that is listed is in a rule that says yes.
    let cases: Value = serde_json::from_str(include_str!("../conformance/cedar-4.json")).expect("cases");
    let yes = |c: &&Value| c["says"] == "yes";
    let sources: Vec<&str> =
        cases["cases"].as_array().expect("cases").iter().filter(yes).filter_map(|c| c["source"].as_str()).collect();
    for (form, example) in listed["forms"].as_object().expect("forms") {
        let example = example.as_str().expect("an example");
        assert!(sources.iter().any(|source| source.contains(example)), "{form}: {example}");
    }
    let limits = [
        ("sourceBytes", MAX_SOURCE),
        ("tokens", MAX_TOKENS),
        ("depth", MAX_DEPTH),
        ("settingsBytes", MAX_SETTINGS),
        ("nameBytes", MAX_NAME),
    ];
    for (name, limit) in limits {
        assert_eq!(listed[name], json!(limit), "{name}");
    }
    assert_eq!(listed["cedar"], cases["cedar"]);
    assert!(include_str!("../Cargo.toml").contains(&format!("\"={}\"", cases["cedar"].as_str().expect("text"))));
}

/// What someone might install to stall a reader or bring it down. Each is within the limits.
#[test]
fn a_hostile_rule_costs_little_and_breaks_nothing() {
    let any = |condition: &str, times: usize, by: &str| when(&vec![condition; times].join(by));
    let mut pairs = json!(1);
    while pairs.to_string().len() < 1500 {
        pairs = json!([pairs, [pairs]]);
    }
    let numbers: Vec<u32> = (0..900).collect();
    let cases = [
        (
            when(&format!(r#"context.act like "{}b""#, "*a".repeat(1900))),
            json!({}),
            None,
        ),
        (
            any(r#"context.act == "a""#, 60, " || "),
            json!({}),
            Some(false),
        ),
        (
            any(
                "context.settings.s.containsAll(context.settings.s)",
                28,
                " && ",
            ),
            json!({ "s": numbers }),
            Some(true),
        ),
        (
            any(
                "context.settings.s.contains(context.settings.s)",
                28,
                " || ",
            ),
            json!({ "s": pairs }),
            Some(false),
        ),
        (
            any(r#"datetime("2026-01-01") < datetime("2026-01-02")"#, 25, " && "),
            json!({}),
            Some(true),
        ),
        (
            "permit(principal, action, resource) when { 1 };".repeat(35),
            json!({}),
            Some(false),
        ),
        (
            when(&format!("context{} == 1", ".a".repeat(200))),
            json!({}),
            Some(false),
        ),
        (when(&format!("{}true", "!".repeat(400))), json!({}), None),
        ("@".repeat(500), json!({}), None),
        ("permit(".repeat(16), json!({}), None),
        ("\u{e9}".repeat(500), json!({}), None),
        (
            format!(
                "permit(principal, action, resource) when {{ \"{}",
                "\\".repeat(3000)
            ),
            json!({}),
            None,
        ),
        // names that Cedar's own JSON gives a meaning are only names here
        (
            when("context.settings has __entity"),
            json!({ "__entity": { "type": "Account", "id": "a1" } }),
            Some(true),
        ),
    ];
    let act = "a".repeat(colophon_rules::MAX_NAME);
    let start = std::time::Instant::now();
    for (source, settings, expected) in &cases {
        let question = Question {
            act: &act,
            account: "a1",
            at: u64::MAX / 2,
        };
        assert_eq!(
            allows(source, settings, &Question { at: 0, ..question }),
            *expected,
            "{}",
            source.chars().take(120).collect::<String>()
        );
        // a time Cedar cannot write has no answer, and is never a crash
        assert_eq!(allows(source, settings, &question), None);
    }
    assert!(start.elapsed().as_secs() < 5, "{:?}", start.elapsed());
}

/// Rules broken at random: every one gets an answer, the same one twice, and a rule that can say
/// yes never does so past a `forbid` that covers everything.
#[test]
fn a_broken_rule_gets_an_answer_and_none_gets_past_a_forbid() {
    let whole = [
        r#"permit(principal, action, resource) when { ["notes.read"].contains(context.act) };"#,
        r#"permit(principal, action == Action::"read", resource) unless { context.settings.off };"#,
        r#"permit(principal, action, resource) when { context.now.toTime() < duration("9h") && context.settings has n };"#,
    ];
    let scraps = [
        "\"",
        "\\",
        "\\u{0}",
        "\\u{110000}",
        "(",
        ")",
        "{",
        "}",
        "[",
        "]",
        ";",
        "//",
        "/*",
        "@a",
        "?principal",
        "if",
        "then",
        "else",
        "!",
        "-",
        "9223372036854775808",
        "ip(\"::1\")",
        "datetime(\"x\")",
        "decimal(\"1.\")",
        "context",
        ".",
        "has",
        "like",
        "is",
        "in",
        "\u{0}",
        "\u{202e}",
        "é",
        "😀",
        "forbid(principal, action, resource);",
        "true",
        "||",
        "&&",
        // and some that leave it a rule
        " ",
        "\n",
        "// so\n",
        " when { true }",
        " unless { false }",
        " when { context.settings.n == 1 }",
        " when { 1 }",
    ];
    let mut state = 7_u64;
    let mut below = |n: usize| {
        // xorshift: the same rules every run
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        usize::try_from(state >> 11).expect("64 bits") % n
    };
    let settings = [
        json!({ "off": false, "n": 1 }),
        json!({ "off": true, "n": [1, { "n": null }] }),
        json!({ "é\u{1f600}": "\"", "n": 9_007_199_254_740_991_u64 }),
        json!({}),
    ];
    let (mut said, mut changed) = ([0; 3], [0; 3]);
    for _ in 0..8_000 {
        let before = whole[below(whole.len())];
        // the question each rule was written for, and one time in three any other
        let odd = below(3) == 0;
        let mut any = |n: usize| if odd { below(n) } else { 0 };
        let settings = &settings[any(settings.len())];
        let q = Question {
            act: ["notes.read", "notes.read", "read", "\"\u{0}", ""][any(5)],
            account: ["ada", "", "a\"::\"b"][any(3)],
            at: [1_798_099_200, 1_798_140_000, 0, 9_007_199_254_740_991][any(4)],
        };
        let mut source: Vec<char> = before.chars().collect();
        for _ in 0..below(3) {
            // in the middle of something, or between its last brace and the end
            let i = if below(2) == 0 {
                below(source.len() + 1)
            } else {
                source.len() - 1
            };
            let cut = if below(2) == 0 {
                i
            } else {
                (i + below(8)).min(source.len())
            };
            source.splice(i..cut, scraps[below(scraps.len())].chars());
        }
        let source: String = source.into_iter().collect();
        let says = allows(&source, settings, &q);
        assert_eq!(says, allows(&source, settings, &q), "{source}");
        // A rule stays what it is under a comment, and under a `forbid` says no and nothing else.
        let after = |more: &str| allows(&format!("{more}{source}"), settings, &q);
        assert_eq!(after("// so\n"), says, "{source}");
        let forbidden = after("forbid(principal, action, resource);");
        assert_eq!(forbidden, says.map(|_| false), "{source}");
        let said_what = says.map_or(2, usize::from);
        said[said_what] += 1;
        changed[said_what] += usize::from(source != before);
    }
    assert!(
        said.iter().chain(&changed).all(|n| *n > 50),
        "no, yes, cannot tell: {said:?}, and of the changed ones {changed:?}"
    );
}
