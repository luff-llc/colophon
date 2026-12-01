use colophon_core::domain::{module, NAMESPACES};
fn schemas() -> Vec<serde_json::Value> {
    NAMESPACES
        .iter()
        .map(|name| {
            let m = module(name).expect("Built-in domain exists");
            serde_json::json!({"namespace":name,"operations":m.operations(),"queries":m.queries()})
        })
        .collect()
}

fn main() {
    println!(
        "{}",
        serde_json::to_string_pretty(&schemas()).expect("Schemas are JSON")
    );
}

#[test]
fn committed_domain_kits_match_the_core() -> Result<(), Box<dyn std::error::Error>> {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let mut child = Command::new("python3")
        .args(["../../scripts/generate-swift-domains.py", "--check", "-"])
        .stdin(Stdio::piped())
        .spawn()?;
    child
        .stdin
        .take()
        .expect("piped schema input")
        .write_all(&serde_json::to_vec(&schemas())?)?;
    assert!(child.wait()?.success());
    Ok(())
}
