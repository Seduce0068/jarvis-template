#![forbid(unsafe_code)]
// Dependency advisory audit gate for rust/Cargo.lock and ui/Cargo.lock.
// Pure-Rust port of check-dependency-audit.sh.

use std::env;
use std::ffi::OsStr;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

const CONFIG_FILE: &str = "audit.toml";
const LOCK_FILES: [&str; 2] = ["rust/Cargo.lock", "ui/Cargo.lock"];
const DB_STALE_DAYS: i128 = 14;
const SECONDS_PER_DAY: i128 = 86400;

fn is_posix_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\x0b' | '\x0c' | '\r')
}

fn root_from_script_file(path: &Path) -> Option<PathBuf> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        env::current_dir().ok()?.join(path)
    };
    let script_dir = absolute.parent()?;
    script_dir.parent()?.parent().map(Path::to_path_buf)
}

fn repo_root() -> PathBuf {
    if let Some(value) = env::var_os("JARVIS_REPO_ROOT") {
        if !value.is_empty() {
            return PathBuf::from(value);
        }
    }
    if let Some(value) = env::var_os("RUST_SCRIPT_PATH") {
        if !value.is_empty() {
            if let Some(root) = root_from_script_file(Path::new(&value)) {
                return root;
            }
        }
    }
    let compiled = Path::new(file!());
    if compiled.is_absolute() {
        if let Some(root) = root_from_script_file(compiled) {
            return root;
        }
    }
    let cwd = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let mut cursor: Option<&Path> = Some(cwd.as_path());
    while let Some(dir) = cursor {
        if dir.join(".git").exists()
            || (dir.join("ci").join("scripts").is_dir() && dir.join("Makefile").is_file())
        {
            return dir.to_path_buf();
        }
        cursor = dir.parent();
    }
    cwd
}

fn current_epoch() -> i128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i128)
        .unwrap_or(0)
}

fn fail(token: &str) -> ExitCode {
    eprintln!("FAIL {token}");
    ExitCode::from(1)
}

fn unverified(token: &str) -> ExitCode {
    eprintln!("UNVERIFIED {token}");
    ExitCode::SUCCESS
}

fn fetch_from_env() -> bool {
    match env::var_os("DEPENDENCY_AUDIT_FETCH") {
        Some(value) => match value.to_str() {
            Some("1" | "true" | "TRUE" | "yes" | "YES" | "on" | "ON") => true,
            _ => false,
        },
        None => false,
    }
}

fn parse_ignore_ids(config: &str) -> Vec<String> {
    let mut ids = Vec::new();
    for line in config.lines() {
        let line = line.trim_start_matches(is_posix_space);
        let bytes = line.as_bytes();
        if bytes.len() < 19 || bytes[0] != b'"' {
            continue;
        }
        if &bytes[1..8] != b"RUSTSEC" || bytes[8] != b'-' || bytes[13] != b'-' || bytes[18] != b'"'
        {
            continue;
        }
        if !bytes[9..13].iter().all(u8::is_ascii_digit)
            || !bytes[14..18].iter().all(u8::is_ascii_digit)
        {
            continue;
        }
        ids.push(line[1..18].to_string());
    }
    ids
}

fn parse_review_deadline(config: &str) -> Option<String> {
    for line in config.lines() {
        let line = line.trim_start_matches(is_posix_space);
        let line = match line.strip_prefix('#') {
            Some(rest) => rest,
            None => continue,
        };
        let line = line.trim_start_matches(is_posix_space);
        let line = match line.strip_prefix("再評価日:") {
            Some(rest) => rest,
            None => continue,
        };
        let line = line.trim_start_matches(is_posix_space);
        let mut chars = line.chars();
        let first = match chars.next() {
            Some(c) if c.is_ascii_digit() => c,
            _ => continue,
        };
        let mut token = String::new();
        token.push(first);
        for c in chars {
            if c.is_whitespace() || c == '（' {
                break;
            }
            token.push(c);
        }
        return Some(token);
    }
    None
}

fn parse_date_epoch(value: &str) -> Option<i128> {
    let output = Command::new("date")
        .arg("-d")
        .arg(value)
        .arg("+%s")
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let stdout = std::str::from_utf8(&output.stdout).ok()?;
    let trimmed = stdout.trim_end_matches('\n');
    if trimmed.is_empty() || !trimmed.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    trimmed.parse::<i128>().ok()
}

fn git_db_epoch(db_dir: &Path) -> i128 {
    let output = Command::new("git")
        .arg("-C")
        .arg(db_dir)
        .args(["log", "-1", "--format=%ct"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output();
    let output = match output {
        Ok(output) if output.status.success() => output,
        _ => return 0,
    };
    let stdout = match std::str::from_utf8(&output.stdout) {
        Ok(text) => text,
        Err(_) => return 0,
    };
    let trimmed = stdout.trim_end_matches('\n');
    if trimmed.is_empty() || !trimmed.bytes().all(|byte| byte.is_ascii_digit()) {
        return 0;
    }
    trimmed.parse::<i128>().unwrap_or(0)
}

fn main() -> ExitCode {
    let root = repo_root();
    if env::set_current_dir(&root).is_err() {
        return ExitCode::from(1);
    }

    let mut fetch = fetch_from_env();
    let args: Vec<_> = env::args_os().skip(1).collect();
    if args.len() > 1 {
        return fail("BAD_USAGE");
    }
    if let Some(arg) = args.first() {
        if arg == OsStr::new("--fetch") {
            fetch = true;
        } else {
            return fail("BAD_USAGE");
        }
    }

    let tool_ok = Command::new("cargo")
        .args(["audit", "--version"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|status| status.success())
        .unwrap_or(false);
    if !tool_ok {
        return fail("AUDIT_TOOL_MISSING");
    }

    if !Path::new(CONFIG_FILE).is_file() {
        return fail("AUDIT_CONFIG_MISSING");
    }
    for lock in LOCK_FILES {
        if !Path::new(lock).is_file() {
            return fail("AUDIT_LOCKFILE_MISSING");
        }
    }

    let config_bytes = fs::read(CONFIG_FILE).unwrap_or_default();
    let config = String::from_utf8_lossy(&config_bytes);
    let ignore_ids = parse_ignore_ids(&config);

    if !ignore_ids.is_empty() {
        let deadline = match parse_review_deadline(&config) {
            Some(value) if !value.is_empty() => value,
            _ => return fail("AUDIT_REVIEW_DATE_MISSING"),
        };
        let deadline_epoch = match parse_date_epoch(&deadline) {
            Some(value) => value,
            None => return fail("AUDIT_REVIEW_DATE_INVALID"),
        };
        if current_epoch() > deadline_epoch {
            return fail("AUDIT_IGNORE_EXPIRED");
        }
    }

    let cargo_home = match env::var_os("CARGO_HOME") {
        Some(value) if !value.is_empty() => PathBuf::from(value),
        _ => {
            let home = env::var_os("HOME").unwrap_or_default();
            PathBuf::from(home).join(".cargo")
        }
    };
    let db_dir = cargo_home.join("advisory-db");

    if fetch {
        let fetch_ok = Command::new("cargo")
            .args(["audit", "update-db"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|status| status.success())
            .unwrap_or(false);
        if !fetch_ok {
            return fail("AUDIT_FETCH_FAILED");
        }
    } else {
        if !db_dir.is_dir() {
            return unverified("AUDIT_DB_UNVERIFIED");
        }
        let inside_work_tree = Command::new("git")
            .arg("-C")
            .arg(&db_dir)
            .args(["rev-parse", "--is-inside-work-tree"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|status| status.success())
            .unwrap_or(false);
        if inside_work_tree {
            let db_epoch = git_db_epoch(&db_dir);
            let max_age = DB_STALE_DAYS * SECONDS_PER_DAY;
            if db_epoch == 0 || (current_epoch() - db_epoch) > max_age {
                return unverified("AUDIT_DB_STALE");
            }
        } else {
            return unverified("AUDIT_DB_UNVERIFIED");
        }
    }

    for lock in LOCK_FILES {
        println!("== dependency audit: {lock} ==");
        let _ = io::stdout().flush();
        let mut command = Command::new("cargo");
        command
            .arg("audit")
            .arg("--no-fetch")
            .arg("--file")
            .arg(lock);
        for id in &ignore_ids {
            command.arg("--ignore").arg(id);
        }
        let audit_ok = command
            .status()
            .map(|status| status.success())
            .unwrap_or(false);
        if !audit_ok {
            return fail("AUDIT_VULNERABILITIES_FOUND");
        }
    }

    println!("check-dependency-audit: ok={}", LOCK_FILES.len());
    ExitCode::SUCCESS
}
