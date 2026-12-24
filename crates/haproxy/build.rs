//! Tells `-vv` which compiler built the binary.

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
    println!("cargo:rerun-if-changed=build.rs");
}
