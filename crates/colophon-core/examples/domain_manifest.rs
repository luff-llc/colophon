//! Print the compiled registry, optionally with a fifth, app-owned domain.
use colophon_core::domain::{
    AdmittedOperation, AppDomain, AuthorContext, DomainRegistry, ModuleManifest, RegistryManifest,
};
use colophon_core::{Error, Result};
use serde_json::{json, Value};

struct Bookmarks;

impl AppDomain for Bookmarks {
    fn manifest(&self) -> ModuleManifest {
        let registry: RegistryManifest = serde_json::from_str(include_str!(
            "../../../contracts/domain-module/example.json"
        ))
        .expect("the bookmarks contract is valid JSON");
        registry
            .modules
            .into_iter()
            .next()
            .expect("bookmarks module")
    }

    fn initial_state(&self, _: &str) -> Value {
        json!({})
    }

    fn apply(
        &self,
        _: &str,
        state: &mut Value,
        op: &AdmittedOperation,
        _: &AuthorContext,
        _: bool,
    ) {
        if op.kind == "save" {
            if let Some(id) = op.payload["id"].as_str() {
                state[id] = op.payload.clone();
            }
        }
    }

    fn query(&self, _: &str, state: &Value, name: &str, args: &Value) -> Result<Value> {
        match (name, args["id"].as_str()) {
            ("bookmark", Some(id)) => Ok(state.get(id).cloned().unwrap_or(Value::Null)),
            _ => Err(Error("Unknown bookmark query or missing ID".into())),
        }
    }
}

fn main() -> Result<()> {
    let mut registry = DomainRegistry::default();
    match std::env::args().nth(1).as_deref() {
        Some("--bookmarks") => registry.register(Bookmarks)?,
        None => {}
        Some(_) => return Err(Error("Usage: domain_manifest [--bookmarks]".into())),
    }
    println!("{}", serde_json::to_string_pretty(&registry.manifest())?);
    Ok(())
}
