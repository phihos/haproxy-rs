//! Tells `-vv` which compiler built the binary and which TLS library it has.

use std::process::Command;

fn main() {
    let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let version = Command::new(rustc)
        .arg("--version")
        .output()
        .ok()
        .and_then(|out| String::from_utf8(out.stdout).ok())
        .unwrap_or_else(|| "rustc".to_string());
    println!("cargo:rustc-env=BUILD_RUSTC={}", version.trim());
    let lock = std::fs::read_to_string("../../Cargo.lock").unwrap_or_default();
    let rustls = lock
        .split("[[package]]")
        .find(|package| package.contains("\nname = \"rustls\"\n"))
        .and_then(|package| package.split("\nversion = \"").nth(1))
        .and_then(|rest| rest.split('"').next())
        .unwrap_or_default();
    println!("cargo:rustc-env=BUILD_RUSTLS={rustls}");
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=../../Cargo.lock");
}
