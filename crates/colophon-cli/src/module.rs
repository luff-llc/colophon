//! `colophon module read`: everything a module's document brings, checked as a library would
//! check it. `law module read` cannot do this, because the core that knows kinds is built on it.
use crate::commands::{ok, Reply};
use crate::error::{CliError, CliResult};
use colophon_core::v05::kinds::{Kind, Kinds};
use colophon_core::v05::terms::valid_namespace;
use colophon_law::file::parse_json;
use colophon_law::modules::installed::Module;
use colophon_translate::{parts, Installed, KindName, Translation};
use serde_json::{json, Value};
use std::collections::BTreeMap;

/// Where a module that leaves its section open is put to be read, when nobody says.
const ANYWHERE: &str = "section";

/// What a module brings, and everything wrong with it.
pub struct Checked {
    /// The module, in the section it was put into.
    pub module: Module,
    /// What a library, or whoever installs it, would refuse. Empty if nothing.
    pub wrong: Vec<String>,
    /// What this cannot say from the document alone.
    pub unknown: Vec<String>,
}

/// Check a module's document. An error means it is not a module at all, or not one for `into`.
pub fn check(document: &Value, into: Option<&str>) -> Result<Checked, String> {
    let mut module = Module::read(document).map_err(|e| e.0)?;
    let mut unknown = vec![];
    if into.is_some() || module.is_open() {
        module = module.put_into(into.unwrap_or(ANYWHERE)).map_err(|e| e.0)?;
    }
    let mut wrong = vec![];
    let mut kinds: BTreeMap<&str, Kinds> = BTreeMap::new();
    for (ns, documents) in &module.kinds {
        if !valid_namespace(ns) {
            wrong.push(format!("kinds: {ns:?} is not a namespace"));
        }
        match Kinds::parse(documents.as_array().cloned().unwrap_or_default()) {
            Ok(parsed) => {
                for kind in parsed.iter().filter(|k| !k.readable()) {
                    unknown.push(format!("{ns}/{} is written in a later language", kind.name));
                }
                kinds.insert(ns, parsed);
            }
            Err(e) => {
                let alone = documents.as_array().into_iter().flatten();
                let named: Vec<String> = alone
                    .filter_map(|d| Kind::parse(d.clone()).err().map(|e| (d, e)))
                    .map(|(d, e)| format!("the kinds of {ns}, {}: {e}", d["name"]))
                    .collect();
                match named.is_empty() {
                    true => wrong.push(format!("the kinds of {ns}: {e}")),
                    false => wrong.extend(named),
                }
            }
        }
    }
    for (name, document) in &module.translations {
        match translation(document, &kinds) {
            Ok(None) => {}
            Ok(Some(open)) => unknown.push(format!("translation {name}: {open}")),
            Err(e) => wrong.push(format!("translation {name}: {e}")),
        }
    }
    for (name, rule) in &module.rules {
        let rule = rule.to_json();
        match (rule["engine"].as_str(), rule["source"].as_str()) {
            (Some(colophon_law::rules::CEDAR), Some(source)) => {
                if let Err(e) = colophon_rules::check(source) {
                    wrong.push(format!("rule {name}: {e}"));
                }
            }
            _ => unknown.push(format!("rule {name} is for an engine this version lacks")),
        }
    }
    if module.agent.is_some() {
        unknown.push("its agent is checked by what runs it".into());
    }
    Ok(Checked {
        module,
        wrong,
        unknown,
    })
}

/// Check a translation against the kinds the module brings and those of the built-in parts, as far
/// as it is between them.
fn translation(document: &Value, kinds: &BTreeMap<&str, Kinds>) -> Result<Option<String>, String> {
    let t = Translation::read(document).map_err(|e| e.to_string())?;
    let find = |end: &KindName| -> Result<Option<Kind>, String> {
        let part = parts().iter().find(|p| p.name == *end);
        match kinds.get(end.namespace.as_str()) {
            None => Ok(part.map(|p| p.kind.clone())),
            Some(brought) => match brought.get(&end.kind) {
                Some(kind) => Ok(Some(kind.clone())),
                None => Err(format!(
                    "the module's {} has no {}",
                    end.namespace, end.kind
                )),
            },
        }
    };
    if t.can_write() && parts().iter().any(|p| p.name == t.from) {
        return Err(format!(
            "{} is written only by its own commands, so this needs \"back\": false",
            t.from
        ));
    }
    let (from, to) = (find(&t.from)?, find(&t.to)?);
    match (from, to) {
        (Some(from), Some(to)) => {
            Installed::new(t, &from, &to).map_err(|e| e.to_string())?;
            Ok(None)
        }
        (from, _) => {
            let missing = if from.is_none() { &t.from } else { &t.to };
            Ok(Some(format!("the module does not bring {missing}")))
        }
    }
}

/// `module read FILE [--into SECTION]`.
pub(crate) fn read(path: &str, into: Option<&str>) -> CliResult<Reply> {
    let at = |e: String| CliError::local(format!("{path}: {e}"));
    let text = std::fs::read_to_string(path).map_err(|e| at(e.to_string()))?;
    let document = parse_json(&text).map_err(|e| at(e.0))?;
    let Checked {
        module,
        wrong,
        unknown,
    } = check(&document, into).map_err(at)?;
    if !wrong.is_empty() {
        return Err(at(wrong.join("\n  ")));
    }
    let open = into.is_none() && module.section.is_some();
    let mut lines = vec![format!(
        "{} ({}): {}",
        module.name, module.digest, module.about
    )];
    if open {
        lines.push(format!("  fits any section, shown here as {ANYWHERE:?}"));
    }
    for (ns, documents) in &module.kinds {
        for name in documents.as_array().into_iter().flatten() {
            lines.push(format!(
                "  kind {ns}/{}",
                name["name"].as_str().unwrap_or("")
            ));
        }
    }
    lines.extend(
        module
            .translations
            .keys()
            .map(|t| format!("  translation {t}")),
    );
    lines.extend(module.rules.keys().map(|r| format!("  rule {r}")));
    for ask in &module.asks {
        lines.push(format!("  asks {}: {}", ask.id, ask.acts.join(", ")));
    }
    lines.extend(unknown.iter().map(|u| format!("  not checked: {u}")));
    let value = json!({"ok": true, "name": module.name, "digest": module.digest,
        "section": if open { None } else { module.section }, "anySection": open,
        "notChecked": unknown});
    Ok(ok(value, lines.join("\n")))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    type Change = &'static dyn Fn(&mut Value);

    fn module() -> Value {
        json!({
            "format": "colophon/module/1", "name": "tidy", "about": "Tidies.",
            "kinds": {"@.tidy": [
                {"name": "answer", "version": 2, "merge": "fields", "required": [], "maxBytes": 1024,
                    "fields": {"text": {"type": "string", "max": 100}, "done": {"type": "boolean"}},
                    "rules": {"writers": {"text": ["maker"]}}},
                {"name": "ask", "version": 2, "merge": "fields", "required": [], "maxBytes": 1024,
                    "fields": {"title": {"type": "string", "max": 100}}}
            ]},
            "translations": {"ask-as-answer": {
                "format": "colophon/translation/1", "engine": "fields/1", "name": "ask-as-answer",
                "about": "An ask, read as an answer.",
                "from": {"namespace": "@.tidy", "kind": "ask"},
                "to": {"namespace": "@.tidy", "kind": "answer"},
                "fields": {"text": {"from": "title"}}
            }},
            "asks": [{"id": "work", "acts": ["@.read", "@.tidy.write"]}]
        })
    }

    #[test]
    fn a_whole_module_is_read_in_any_section() {
        for into in [None, Some("stock"), Some("a.b_c")] {
            let read = check(&module(), into).unwrap();
            assert_eq!((read.wrong, read.unknown), (vec![], vec![]), "{into:?}");
            let there = into.unwrap_or(ANYWHERE);
            assert!(read.module.kinds.contains_key(&format!("{there}.tidy")));
            assert_eq!(read.module.asks[0].acts[1], format!("{there}.tidy.write"));
            assert_eq!(read.module.digest, Module::read(&module()).unwrap().digest);
        }
        assert!(check(&module(), Some("Stock")).is_err());
        assert!(check(&module(), Some("")).is_err());
    }

    #[test]
    fn what_a_library_would_refuse_is_named() {
        let wrong = |change: Change| {
            let mut m = module();
            change(&mut m);
            check(&m, None).unwrap().wrong.join("; ")
        };
        let named: [(&str, Change); 7] = [
            ("the kinds of section.tidy", &|m| {
                m["kinds"]["@.tidy"][0]["fields"]["text"]["type"] = "word".into()
            }),
            ("the kinds of section.tidy", &|m| {
                m["kinds"]["@.tidy"].as_array_mut().unwrap().reverse()
            }),
            ("the kinds of section.tidy", &|m| {
                m["kinds"]["@.tidy"][0]["rules"]["writers"]["text"] = json!(["whoever"])
            }),
            ("translation ask-as-answer", &|m| {
                m["translations"]["ask-as-answer"]["fields"]["text"]["from"] = "name".into()
            }),
            ("has no asks", &|m| {
                m["translations"]["ask-as-answer"]["from"]["kind"] = "asks".into()
            }),
            ("needs \"back\": false", &|m| {
                let t = &mut m["translations"]["ask-as-answer"];
                t["from"] = json!({"namespace": "reading.saved", "kind": "item"});
            }),
            (
                "rule hours",
                &|m| m["rules"] = json!({"hours": {"format": "colophon/rule/1", "engine": "cedar/4", "source": "permit("}}),
            ),
        ];
        for (says, change) in named {
            let out = wrong(change);
            assert!(out.contains(says), "{says}: {out:?}");
        }
    }

    #[test]
    fn an_at_sign_that_names_no_section_is_refused() {
        let mut m = module();
        m["asks"][0]["acts"][0] = "@read".into();
        for into in [None, Some("stock")] {
            let refused = check(&m, into).err().unwrap();
            assert!(refused.contains("names no section"), "{refused}");
        }
    }

    #[test]
    fn a_built_in_part_is_read_from() {
        let mut m = module();
        let t = &mut m["translations"]["ask-as-answer"];
        t["from"] = json!({"namespace": "reading.saved", "kind": "item"});
        t["back"] = json!(false);
        let read = check(&m, None).unwrap();
        assert_eq!((read.wrong, read.unknown), (vec![], vec![]));
    }

    #[test]
    fn a_kind_the_library_brings_is_left_open() {
        let mut m = module();
        m["translations"]["ask-as-answer"]["to"]["namespace"] = "board".into();
        let read = check(&m, Some("stock")).unwrap();
        assert!(read.wrong.is_empty());
        assert!(
            read.unknown[0].contains("board/answer"),
            "{:?}",
            read.unknown
        );
    }
}
