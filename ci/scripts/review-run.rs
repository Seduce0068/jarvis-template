#![forbid(unsafe_code)]
// CI-2: runtime-agnostic adapter for review-flow commands.
//
// Pure-Rust port of review-run.sh. The backend is selected via
// JARVIS_REVIEW_RUNNER (default: opencode) without touching workflow files.
//
// Usage:
//   review-run "<prompt>" [--json]
//
// Runner argument shapes:
//   opencode (default) : run <prompt> [--json]
//   dsh                : --profile <profile> [--json] <prompt>
//   other              : run <prompt> [--json]

use std::env;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

#[cfg(unix)]
use std::io;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
#[cfg(unix)]
use std::os::unix::process::CommandExt;

fn is_executable_file(path: &Path) -> bool {
    match fs::metadata(path) {
        Ok(meta) if meta.is_file() => {
            #[cfg(unix)]
            {
                meta.permissions().mode() & 0o111 != 0
            }
            #[cfg(not(unix))]
            {
                true
            }
        }
        _ => false,
    }
}

fn find_executable(name: &OsStr) -> Option<PathBuf> {
    if name.is_empty() {
        return None;
    }
    if name.to_string_lossy().contains('/') {
        let path = PathBuf::from(name);
        return if is_executable_file(&path) {
            Some(path)
        } else {
            None
        };
    }
    let path_var = env::var_os("PATH")?;
    for dir in env::split_paths(&path_var) {
        let candidate = dir.join(name);
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
    }
    None
}

fn main() -> ExitCode {
    let args: Vec<OsString> = env::args_os().skip(1).collect();
    if args.is_empty() || args[0].is_empty() {
        eprintln!("usage: review-run.sh <prompt> [--json]");
        return ExitCode::from(1);
    }
    let prompt = args[0].clone();

    let runner = env::var_os("JARVIS_REVIEW_RUNNER")
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| OsString::from("opencode"));
    if find_executable(&runner).is_none() {
        eprintln!(
            "ERROR: review runner '{}' not found on PATH",
            runner.to_string_lossy()
        );
        return ExitCode::from(127);
    }

    let mut want_json = false;
    for arg in &args[1..] {
        if arg.as_os_str() == OsStr::new("--json") {
            want_json = true;
        } else {
            eprintln!("ERROR: unsupported flag: {}", arg.to_string_lossy());
            return ExitCode::from(2);
        }
    }

    let mut runner_args: Vec<OsString> = Vec::new();
    if runner.to_string_lossy() == "dsh" {
        let profile = env::var_os("JARVIS_REVIEW_RUNNER_PROFILE")
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| OsString::from("headless"));
        runner_args.push(OsString::from("--profile"));
        runner_args.push(profile);
        if want_json {
            runner_args.push(OsString::from("--json"));
        }
        runner_args.push(prompt);
    } else {
        runner_args.push(OsString::from("run"));
        runner_args.push(prompt);
        if want_json {
            runner_args.push(OsString::from("--json"));
        }
    }

    #[cfg(unix)]
    {
        let err = Command::new(&runner).args(&runner_args).exec();
        let code = if err.kind() == io::ErrorKind::NotFound {
            127
        } else {
            126
        };
        eprintln!(
            "ERROR: failed to execute review runner '{}': {}",
            runner.to_string_lossy(),
            err
        );
        return ExitCode::from(code);
    }

    #[cfg(not(unix))]
    {
        match Command::new(&runner).args(&runner_args).status() {
            Ok(status) => {
                if status.success() {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::from(1)
                }
            }
            Err(err) => {
                eprintln!(
                    "ERROR: failed to execute review runner '{}': {}",
                    runner.to_string_lossy(),
                    err
                );
                ExitCode::from(127)
            }
        }
    }
}
