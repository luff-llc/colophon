//! Answers one case on standard input, with its own `kinds`, as `conformance/translation/cases.json`
//! writes them. `scripts/translate-record.ts` compares it with the JavaScript reader.
#![allow(clippy::unwrap_used)]

#[path = "../tests/answer/mod.rs"]
mod answer;

fn main() {
    let case: serde_json::Value = serde_json::from_reader(std::io::stdin()).unwrap();
    println!("{}", answer::answer(&case, &answer::kinds(&case["kinds"])));
}
