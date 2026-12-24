//! Compiles the Swift part that talks to the Secure Enclave. Swift comes with the Xcode
//! command line tools, which building for macOS needs anyway.
use std::{env, path::PathBuf, process::Command};

fn output(command: &mut Command) -> String {
    let result = command.output().unwrap_or_else(|e| panic!("{command:?}: {e}"));
    assert!(result.status.success(), "{command:?}: {}", String::from_utf8_lossy(&result.stderr));
    String::from_utf8(result.stdout).unwrap().trim().to_owned()
}

fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    println!("cargo::rerun-if-changed=native/system.swift");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("macos") {
        return;
    }
    let out = PathBuf::from(env::var("OUT_DIR").unwrap());
    let arch = match env::var("CARGO_CFG_TARGET_ARCH").as_deref() {
        Ok("aarch64") => "arm64",
        _ => "x86_64",
    };
    let sdk = output(Command::new("xcrun").args(["--sdk", "macosx", "--show-sdk-path"]));
    output(
        Command::new("xcrun")
            .args(["swiftc", "-emit-library", "-static", "-parse-as-library", "-O"])
            .args(["-module-name", "KepSystem", "-target", &format!("{arch}-apple-macosx13.0"), "-sdk", &sdk])
            .arg("native/system.swift")
            .arg("-o")
            .arg(out.join("libkep_system.a")),
    );
    println!("cargo::rustc-link-search=native={}", out.display());
    println!("cargo::rustc-link-search=native={sdk}/usr/lib/swift");
    println!("cargo::rustc-link-lib=static=kep_system");
}
