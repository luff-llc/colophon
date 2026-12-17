//! `cargo run -p colophon-openshell --example compile -- GRANT.json PROFILE.json NOW_MS`:
//! print the compiled result for a grant and profile given as files.
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let [grant, profile, now] = a.as_slice() else {
        return Err("usage: compile GRANT.json PROFILE.json NOW_MS".into());
    };
    let grant: colophon_openshell::Grant = serde_json::from_str(&std::fs::read_to_string(grant)?)?;
    let profile: colophon_openshell::Profile =
        serde_json::from_str(&std::fs::read_to_string(profile)?)?;
    let c =
        colophon_openshell::compile(&grant, &profile, now.parse()?).map_err(|r| r.to_string())?;
    println!("{}", serde_json::to_string_pretty(&c)?);
    Ok(())
}
