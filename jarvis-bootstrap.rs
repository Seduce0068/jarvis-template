#!/usr/bin/env rust-script
#![forbid(unsafe_code)]

// Root compatibility launcher. Bootstrap logic lives in
// scripts/bootstrap/bootstrap.rs; this entry point replaces the historical
// jarvis-bootstrap.sh wrapper so every launcher is Rust.

use std::env;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

fn launcher_dir() -> PathBuf {
    // rust-script exports the path of the script it is running, which stays
    // correct even though argv[0] is the generated binary in some setups.
    let source = env::var_os("RUST_SCRIPT_PATH")
        .map(PathBuf::from)
        .or_else(|| env::args_os().next().map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("."));
    let dir = source
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    if dir.is_absolute() {
        dir
    } else {
        env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(dir)
    }
}

fn main() {
    let project_root = launcher_dir();

    let error = Command::new("rust-script")
        .arg(
            project_root
                .join("scripts")
                .join("bootstrap")
                .join("bootstrap.rs"),
        )
        .arg("--source-root")
        .arg(&project_root)
        .args(env::args_os().skip(1))
        .exec();

    eprintln!("jarvis-bootstrap: failed to exec rust-script: {error}");
    std::process::exit(127);
}
