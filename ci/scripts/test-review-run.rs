#![forbid(unsafe_code)]
// Contract tests for review-run.rs using stub runners (no network/credentials).
// Pure-Rust port of test-review-run.sh.

use std::env;
use std::fs;
use std::io;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const STUB: &str = "#!/usr/bin/env bash\nprintf 'RUNNER=%s\\n' \"$(basename \"$0\")\"\nprintf 'ARGS=%s\\n' \"$*\"\n";

fn repo_root() -> PathBuf {
    if let Some(value) = env::var_os("JARVIS_REPO_ROOT") {
        if !value.is_empty() {
            return PathBuf::from(value);
        }
    }
    if let Some(value) = env::var_os("RUST_SCRIPT_PATH") {
        if !value.is_empty() {
            let path = PathBuf::from(value);
            if let Some(root) = path
                .parent()
                .and_then(|parent| parent.parent())
                .and_then(|parent| parent.parent())
            {
                return root.to_path_buf();
            }
        }
    }
    let compiled = Path::new(file!());
    if compiled.is_absolute() {
        if let Some(root) = compiled
            .parent()
            .and_then(|parent| parent.parent())
            .and_then(|parent| parent.parent())
        {
            return root.to_path_buf();
        }
    }
    if let Ok(cwd) = env::current_dir() {
        let mut cursor: Option<&Path> = Some(cwd.as_path());
        while let Some(dir) = cursor {
            if dir.join(".git").exists()
                || (dir.join("ci").join("scripts").is_dir() && dir.join("Makefile").is_file())
            {
                return dir.to_path_buf();
            }
            cursor = dir.parent();
        }
        return cwd;
    }
    PathBuf::from(".")
}

fn is_executable_file(path: &Path) -> bool {
    match fs::metadata(path) {
        #[cfg(unix)]
        Ok(meta) if meta.is_file() => meta.permissions().mode() & 0o111 != 0,
        #[cfg(not(unix))]
        Ok(meta) if meta.is_file() => {
            let _ = meta;
            true
        }
        _ => false,
    }
}

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn create(prefix: &str) -> io::Result<Self> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let base = env::temp_dir();
        for _ in 0..256 {
            let id = NEXT.fetch_add(1, Ordering::Relaxed);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0);
            let path = base.join(format!("{prefix}-{}-{nanos}-{id}", std::process::id()));
            match fs::create_dir(&path) {
                Ok(()) => {
                    #[cfg(unix)]
                    let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o700));
                    return Ok(TempDir { path });
                }
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(err),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "temporary directory name collision",
        ))
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn base_command(bin: &Path, tmp: &Path) -> Command {
    let mut command = Command::new(bin);
    let mut path_value = tmp.as_os_str().to_os_string();
    path_value.push(":");
    if let Some(old_path) = env::var_os("PATH") {
        path_value.push(old_path);
    }
    command.env("PATH", path_value);
    command
}

fn prepare_runner(adapter: &Path, tmp: &Path) -> Result<PathBuf, ()> {
    if let Some(value) = env::var_os("JARVIS_REVIEW_RUN_BIN") {
        if !value.is_empty() {
            let candidate = PathBuf::from(value);
            if is_executable_file(&candidate) {
                return Ok(candidate);
            }
        }
    }
    let out = tmp.join("review-run-bin");
    let result = Command::new("rustc")
        .args(["--edition", "2021", "-D", "warnings"])
        .arg(adapter)
        .arg("-o")
        .arg(&out)
        .output();
    match result {
        Ok(output) if output.status.success() && is_executable_file(&out) => Ok(out),
        Ok(output) => {
            let stderr = String::from_utf8_lossy(&output.stderr);
            if !stderr.is_empty() {
                eprint!("{stderr}");
                if !stderr.ends_with('\n') {
                    eprintln!();
                }
            }
            eprintln!("ERROR: failed to compile review-run.rs");
            Err(())
        }
        Err(err) => {
            eprintln!("ERROR: failed to run rustc: {err}");
            Err(())
        }
    }
}

fn run_capture(command: &mut Command) -> Vec<u8> {
    command.stderr(Stdio::inherit());
    match command.output() {
        Ok(output) => output.stdout,
        Err(_) => Vec::new(),
    }
}

fn extract_prefixed(stdout: &[u8], prefix: &str) -> String {
    let text = String::from_utf8_lossy(stdout);
    let mut found: Vec<&str> = Vec::new();
    for line in text.lines() {
        if line.starts_with(prefix) {
            found.push(line);
        }
    }
    found.join("\n")
}

fn check(name: &str, expected: &str, actual: &str, ok: &mut u32, fail: &mut u32) {
    if expected == actual {
        println!("  PASS: {name}");
        *ok += 1;
    } else {
        println!("  FAIL: {name} expected=[{expected}] actual=[{actual}]");
        *fail += 1;
    }
}

fn main() -> ExitCode {
    let repo = repo_root();
    let adapter = repo.join("ci").join("scripts").join("review-run.rs");
    let tmp = match TempDir::create("test-review-run") {
        Ok(dir) => dir,
        Err(err) => {
            eprintln!("ERROR: failed to create temp dir: {err}");
            return ExitCode::from(1);
        }
    };

    for name in ["stub-runner", "opencode", "dsh"] {
        let path = tmp.path.join(name);
        if let Err(err) = fs::write(&path, STUB) {
            eprintln!("ERROR: failed to create stub runner '{name}': {err}");
            return ExitCode::from(1);
        }
        #[cfg(unix)]
        if let Err(err) = fs::set_permissions(&path, fs::Permissions::from_mode(0o755)) {
            eprintln!("ERROR: failed to chmod stub runner '{name}': {err}");
            return ExitCode::from(1);
        }
    }

    let runner_bin = match prepare_runner(&adapter, &tmp.path) {
        Ok(path) => path,
        Err(()) => return ExitCode::from(1),
    };

    let mut ok = 0u32;
    let mut fail = 0u32;

    // 0) true default backend: JARVIS_REVIEW_RUNNER unset resolves to opencode.
    let mut command = base_command(&runner_bin, &tmp.path);
    command.env_remove("JARVIS_REVIEW_RUNNER");
    command.arg("/review-flow gate-check 42");
    let out = run_capture(&mut command);
    check(
        "default runner is opencode",
        "RUNNER=opencode",
        &extract_prefixed(&out, "RUNNER="),
        &mut ok,
        &mut fail,
    );
    check(
        "default runner args",
        "ARGS=run /review-flow gate-check 42",
        &extract_prefixed(&out, "ARGS="),
        &mut ok,
        &mut fail,
    );

    // 1) explicit generic runner (non-dsh branch) + prompt forwarding.
    let mut command = base_command(&runner_bin, &tmp.path);
    command.env("JARVIS_REVIEW_RUNNER", "stub-runner");
    command.arg("/review-flow gate-check 42");
    let out = run_capture(&mut command);
    check(
        "explicit generic runner args",
        "ARGS=run /review-flow gate-check 42",
        &extract_prefixed(&out, "ARGS="),
        &mut ok,
        &mut fail,
    );

    // 2) --json flag forwarding
    let mut command = base_command(&runner_bin, &tmp.path);
    command.env("JARVIS_REVIEW_RUNNER", "stub-runner");
    command.args(["/cross-review", "--json"]);
    let out = run_capture(&mut command);
    check(
        "json flag",
        "ARGS=run /cross-review --json",
        &extract_prefixed(&out, "ARGS="),
        &mut ok,
        &mut fail,
    );

    // 3) missing runner fails closed
    let mut command = base_command(&runner_bin, &tmp.path);
    command.env("JARVIS_REVIEW_RUNNER", "does-not-exist");
    command
        .arg("x")
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let success = matches!(command.status(), Ok(status) if status.success());
    if success {
        println!("  FAIL: missing runner should fail");
        fail += 1;
    } else {
        println!("  PASS: missing runner fails");
        ok += 1;
    }

    // 4) unknown flag rejected
    let mut command = base_command(&runner_bin, &tmp.path);
    command.env("JARVIS_REVIEW_RUNNER", "stub-runner");
    command
        .args(["x", "--bogus"])
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let success = matches!(command.status(), Ok(status) if status.success());
    if success {
        println!("  FAIL: unknown flag should be rejected");
        fail += 1;
    } else {
        println!("  PASS: unknown flag rejected");
        ok += 1;
    }

    // 5) dsh backend: non-default branch of argument construction.
    let mut command = base_command(&runner_bin, &tmp.path);
    command.env("JARVIS_REVIEW_RUNNER", "dsh");
    command.arg("/review-flow gate-check 42");
    let out = run_capture(&mut command);
    check(
        "dsh runner args",
        "ARGS=--profile headless /review-flow gate-check 42",
        &extract_prefixed(&out, "ARGS="),
        &mut ok,
        &mut fail,
    );

    // 6) dsh backend: --json before task, overridable profile.
    let mut command = base_command(&runner_bin, &tmp.path);
    command.env("JARVIS_REVIEW_RUNNER", "dsh");
    command.env("JARVIS_REVIEW_RUNNER_PROFILE", "custom");
    command.args(["/cross-review", "--json"]);
    let out = run_capture(&mut command);
    check(
        "dsh runner json/profile args",
        "ARGS=--profile custom --json /cross-review",
        &extract_prefixed(&out, "ARGS="),
        &mut ok,
        &mut fail,
    );

    println!("result: ok={ok} fail={fail}");
    if fail == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}
