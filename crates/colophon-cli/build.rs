//! Names the commit the CLI was built from, for `colophon version`: `COLOPHON_COMMIT` when the
//! build sets it, else the checkout's `HEAD` (with `+` when the tree has changes), else unknown.
use std::process::Command;

fn git(args: &[&str]) -> Option<String> {
    let out = Command::new("git").args(args).output().ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn main() {
    println!("cargo:rerun-if-env-changed=COLOPHON_COMMIT");
    println!("cargo:rerun-if-changed=../../.git/HEAD");
    println!("cargo:rerun-if-changed=../../.git/index");
    let commit = std::env::var("COLOPHON_COMMIT").ok().or_else(|| {
        let head = git(&["rev-parse", "--short=8", "HEAD"])?;
        let dirty = git(&["status", "--porcelain", "--untracked-files=no"])
            .is_some_and(|s| !s.is_empty());
        Some(if dirty { format!("{head}+") } else { head })
    });
    println!(
        "cargo:rustc-env=COLOPHON_COMMIT={}",
        commit.unwrap_or_else(|| "unknown".into())
    );
}
