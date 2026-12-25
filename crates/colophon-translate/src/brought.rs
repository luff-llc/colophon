//! A translation that comes in a module's document.
use std::collections::BTreeMap;

use colophon_core::v05::kinds::{Kind, Kinds};
use serde_json::Value;

use crate::{parts, Installed, KindName, Translation};

/// Check a translation a module brings against the kinds it brings and those of the built-in parts, as far
/// as it is between them.
pub fn check_brought(document: &Value, kinds: &BTreeMap<&str, Kinds>) -> Result<Option<String>, String> {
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
