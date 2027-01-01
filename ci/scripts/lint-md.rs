#![forbid(unsafe_code)]

// Markdown lint gate for tracked Markdown files (R2/R5).
//
// Usage:
//   lint-md [--all] [--staged]
//
// Modes:
//   working (default): tracked *.md changed between MD_LINT_BASE (default HEAD)
//                      and the worktree, plus untracked *.md.
//   staged (--staged or MD_LINT_MODE=staged): staged *.md blobs are expanded
//                      from the index (`git show :<path>`) into a private
//                      scratch dir; untracked *.md are passed as real files.
//                      Findings are mapped back by dropping the scratch prefix.
//   --all: every tracked *.md (baseline included); base and mode are ignored.
// --all and --staged are mutually exclusive (usage error / fail-closed).
//
// Git paths are fetched with core.quotepath=false and -z (NUL-delimited), so
// quoted/non-ASCII/newline paths are never silently excluded.
//
// The npx invocation is pinned via MARKDOWNLINT_VERSION (default 0.50.1) to
// the real package `markdownlint-cli` for BOTH the --version probe and the
// real lint. The probe's reported version must match the pin; an unparseable
// or mismatched probe fails closed.
//
// Output contract: only "<file>: <rule-id>" lines on stdout. Violation text,
// expected/actual values and tool stderr are never emitted. A clean run emits
// one summary line at most. Infrastructure errors fail closed with one stderr
// line.

use std::collections::{BTreeSet, HashSet};
use std::env;
use std::ffi::{OsStr, OsString};
use std::fs::{self, DirBuilder};
use std::io::{self, Write};
#[cfg(unix)]
use std::os::unix::ffi::{OsStrExt, OsStringExt};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

const USAGE: &str = "usage: bash ci/scripts/lint-md.sh [--all] [--staged]";
const DEFAULT_EXCLUDES: &str =
    "todo.md:unknown-tasks-survey.md:local-operations-runbook.md:backup-restore-runbook.md";
const DEFAULT_VERSION: &str = "0.50.1";

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new() -> Option<Self> {
        let mut base = env::temp_dir();
        if base.is_relative() {
            base = env::current_dir().ok()?.join(base);
        }
        let pid = std::process::id();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        for attempt in 0..1000u32 {
            let path = base.join(format!(".lint-md-{pid}-{nanos}-{attempt}"));
            let mut builder = DirBuilder::new();
            #[cfg(unix)]
            builder.mode(0o700);
            match builder.create(&path) {
                Ok(()) => return Some(Self { path }),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(_) => return None,
            }
        }
        None
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn env_nonempty(key: &str) -> Option<OsString> {
    env::var_os(key).filter(|v| !v.is_empty())
}

#[cfg(unix)]
fn os_bytes(value: &OsStr) -> &[u8] {
    value.as_bytes()
}

#[cfg(not(unix))]
fn os_bytes(value: &OsStr) -> &[u8] {
    value.as_encoded_bytes()
}

#[cfg(unix)]
fn os_from_bytes(bytes: Vec<u8>) -> OsString {
    OsString::from_vec(bytes)
}

#[cfg(not(unix))]
fn os_from_bytes(bytes: Vec<u8>) -> OsString {
    OsString::from(String::from_utf8_lossy(&bytes).into_owned())
}

fn lossy(value: &OsStr) -> String {
    #[cfg(unix)]
    {
        String::from_utf8_lossy(value.as_bytes()).into_owned()
    }
    #[cfg(not(unix))]
    {
        value.to_string_lossy().into_owned()
    }
}

fn absolutize(path: PathBuf) -> PathBuf {
    if path.is_absolute() {
        path
    } else {
        match env::current_dir() {
            Ok(cwd) => cwd.join(path),
            Err(_) => path,
        }
    }
}

fn script_root(path: &Path) -> Option<PathBuf> {
    path.parent()?.parent()?.parent().map(Path::to_path_buf)
}

fn resolve_repo_root() -> PathBuf {
    if let Some(v) = env_nonempty("JARVIS_REPO_ROOT") {
        return absolutize(PathBuf::from(v));
    }
    if let Some(v) = env_nonempty("RUST_SCRIPT_PATH") {
        let source = absolutize(PathBuf::from(v));
        if let Some(root) = script_root(&source) {
            return root;
        }
    }
    let file = Path::new(file!());
    if file.is_absolute() {
        if let Some(root) = script_root(file) {
            return root;
        }
    }
    let cwd = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let candidate = cwd.join(file);
    if candidate.is_file() {
        if let Some(root) = script_root(&candidate) {
            return root;
        }
    }
    let abs_cwd = absolutize(cwd.clone());
    for ancestor in abs_cwd.ancestors() {
        if ancestor.join(".git").exists()
            || (ancestor.join("ci").join("scripts").is_dir()
                && ancestor.join("Makefile").is_file())
        {
            return ancestor.to_path_buf();
        }
    }
    cwd
}

fn os_args(items: &[&str]) -> Vec<OsString> {
    items.iter().map(OsString::from).collect()
}

fn normalize_entries(raw: &[u8]) -> Vec<OsString> {
    if raw.contains(&0u8) {
        raw.split(|&b| b == 0)
            .filter(|field| !field.is_empty())
            .map(|field| os_from_bytes(field.to_vec()))
            .collect()
    } else {
        raw.split(|&b| b == b'\n')
            .filter(|line| !line.is_empty())
            .map(|line| os_from_bytes(line.to_vec()))
            .collect()
    }
}

fn git_listing(args: Vec<OsString>, all_flag: &str, fail_msg: &str) -> Result<Vec<u8>, String> {
    let output = Command::new("git")
        .args(args)
        .env("ALL_MODE", all_flag)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output();
    match output {
        Ok(out) if out.status.success() => Ok(out.stdout),
        _ => Err(fail_msg.to_string()),
    }
}

fn is_executable(path: &Path) -> bool {
    match fs::metadata(path) {
        Ok(meta) => {
            if !meta.is_file() {
                return false;
            }
            #[cfg(unix)]
            {
                meta.permissions().mode() & 0o111 != 0
            }
            #[cfg(not(unix))]
            {
                true
            }
        }
        Err(_) => false,
    }
}

fn find_in_path(name: &str) -> bool {
    let path = match env::var_os("PATH") {
        Some(value) => value,
        None => return false,
    };
    for component in env::split_paths(&path) {
        let dir = if component.as_os_str().is_empty() {
            PathBuf::from(".")
        } else {
            component
        };
        if is_executable(&dir.join(name)) {
            return true;
        }
        #[cfg(windows)]
        {
            let pathext = env::var_os("PATHEXT")
                .unwrap_or_else(|| OsString::from(".COM;.EXE;.BAT;.CMD"));
            for ext in pathext.to_string_lossy().split(';').filter(|e| !e.is_empty()) {
                if is_executable(&dir.join(format!("{name}{ext}"))) {
                    return true;
                }
            }
        }
    }
    false
}

fn first_semver(data: &[u8]) -> Option<Vec<u8>> {
    let len = data.len();
    for start in 0..len {
        if !data[start].is_ascii_digit() {
            continue;
        }
        let mut p = start;
        while p < len && data[p].is_ascii_digit() {
            p += 1;
        }
        if p >= len || data[p] != b'.' {
            continue;
        }
        p += 1;
        let second_start = p;
        while p < len && data[p].is_ascii_digit() {
            p += 1;
        }
        if p == second_start || p >= len || data[p] != b'.' {
            continue;
        }
        p += 1;
        let third_start = p;
        while p < len && data[p].is_ascii_digit() {
            p += 1;
        }
        if p == third_start {
            continue;
        }
        return Some(data[start..p].to_vec());
    }
    None
}

fn is_ascii_space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\r' | b'\x0b' | b'\x0c')
}

fn parse_line(line: &[u8], prefix: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let colon = line.iter().position(|&b| b == b':');
    let mut path: &[u8] = match colon {
        Some(index) => &line[..index],
        None => line,
    };
    if path.len() < 4 || !path.ends_with(b".md") {
        return None;
    }
    if !prefix.is_empty() && path.starts_with(prefix) {
        path = &path[prefix.len()..];
    }
    if path.is_empty() {
        return None;
    }
    let rest_start: &[u8] = match colon {
        Some(index) => &line[index + 1..],
        None => line,
    };
    let mut p = 0usize;
    let digits_start = p;
    while p < rest_start.len() && rest_start[p].is_ascii_digit() {
        p += 1;
    }
    if p == digits_start || p >= rest_start.len() || rest_start[p] != b':' {
        return None;
    }
    p += 1;
    let second_start = p;
    while p < rest_start.len() && rest_start[p].is_ascii_digit() {
        p += 1;
    }
    if p == second_start {
        return None;
    }
    let space_start = p;
    while p < rest_start.len() && is_ascii_space(rest_start[p]) {
        p += 1;
    }
    if p == space_start {
        return None;
    }
    let rest = &rest_start[p..];
    let mut i = 0usize;
    while i + 2 < rest.len() {
        if rest[i] == b'M'
            && rest[i + 1] == b'D'
            && rest[i + 2].is_ascii_digit()
        {
            let mut end = i + 2;
            while end < rest.len() && rest[end].is_ascii_digit() {
                end += 1;
            }
            return Some((path.to_vec(), rest[i..end].to_vec()));
        }
        i += 1;
    }
    None
}

fn parse_findings(data: &[u8], prefix: &[u8]) -> Vec<Vec<u8>> {
    let mut unique: BTreeSet<Vec<u8>> = BTreeSet::new();
    for line in data.split(|&b| b == b'\n') {
        if let Some((path, rule)) = parse_line(line, prefix) {
            let mut rendered = Vec::with_capacity(path.len() + 2 + rule.len());
            rendered.extend_from_slice(&path);
            rendered.extend_from_slice(b": ");
            rendered.extend_from_slice(&rule);
            unique.insert(rendered);
        }
    }
    unique.into_iter().collect()
}

fn run(tmp: &TempDir) -> Result<i32, String> {
    let args: Vec<OsString> = env::args_os().skip(1).collect();
    let mut all = false;
    let mut staged_cli = false;
    if let Some(first) = args.first() {
        let bytes = os_bytes(first);
        if bytes == b"--all" {
            all = true;
        } else if bytes == b"--staged" {
            staged_cli = true;
        } else if !bytes.is_empty() {
            return Err(USAGE.to_string());
        }
    }
    if args.len() > 1 {
        return Err(USAGE.to_string());
    }

    let mode_staged = match env::var_os("MD_LINT_MODE") {
        None => false,
        Some(v) if v.is_empty() => false,
        Some(v) => {
            if os_bytes(&v) == b"working" {
                false
            } else if os_bytes(&v) == b"staged" {
                true
            } else {
                return Err("invalid MD_LINT_MODE".to_string());
            }
        }
    };
    let staged = staged_cli || mode_staged;
    if all && staged {
        return Err("usage: --all and --staged are mutually exclusive".to_string());
    }
    let all_flag = if all { "1" } else { "0" };

    let base: OsString = env_nonempty("MD_LINT_BASE").unwrap_or_else(|| OsString::from("HEAD"));
    if !all && !staged {
        let mut spec = base.clone();
        spec.push("^{commit}");
        let status = Command::new("git")
            .arg("rev-parse")
            .arg("--verify")
            .arg(&spec)
            .env("ALL_MODE", all_flag)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        match status {
            Ok(s) if s.success() => {}
            _ => return Err("invalid MD_LINT_BASE".to_string()),
        }
    }

    let (files_raw, untracked_raw) = if all {
        let files = git_listing(
            os_args(&[
                "-c",
                "core.quotepath=false",
                "ls-files",
                "-z",
                "--",
                "*.md",
            ]),
            all_flag,
            "git ls-files '*.md' failed",
        )?;
        (files, Vec::new())
    } else if staged {
        let files = git_listing(
            os_args(&[
                "-c",
                "core.quotepath=false",
                "diff",
                "--cached",
                "--name-only",
                "--diff-filter=ACMR",
                "-z",
                "HEAD",
                "--",
                "*.md",
            ]),
            all_flag,
            "git diff --cached --diff-filter=ACMR HEAD failed",
        )?;
        let untracked = git_listing(
            os_args(&[
                "-c",
                "core.quotepath=false",
                "ls-files",
                "--others",
                "--exclude-standard",
                "-z",
                "--",
                "*.md",
            ]),
            all_flag,
            "git ls-files --others --exclude-standard '*.md' failed",
        )?;
        (files, untracked)
    } else {
        let mut diff_args = os_args(&[
            "-c",
            "core.quotepath=false",
            "diff",
            "--name-only",
            "--diff-filter=ACMR",
            "-z",
        ]);
        diff_args.push(base);
        diff_args.push(OsString::from("--"));
        diff_args.push(OsString::from("*.md"));
        let files = git_listing(
            diff_args,
            all_flag,
            "git diff --name-only --diff-filter=ACMR failed",
        )?;
        let untracked = git_listing(
            os_args(&[
                "-c",
                "core.quotepath=false",
                "ls-files",
                "--others",
                "--exclude-standard",
                "-z",
                "--",
                "*.md",
            ]),
            all_flag,
            "git ls-files --others --exclude-standard '*.md' failed",
        )?;
        (files, untracked)
    };

    let tracked = normalize_entries(&files_raw);
    let untracked = normalize_entries(&untracked_raw);

    let staged_root: Option<PathBuf> = if staged {
        Some(tmp.path().join("staged"))
    } else {
        None
    };
    let mut prefix: Vec<u8> = Vec::new();
    if let Some(root) = &staged_root {
        fs::create_dir_all(root).map_err(|_| "cannot create staged scratch dir".to_string())?;
        prefix.extend_from_slice(os_bytes(root.as_os_str()));
        prefix.push(b'/');
    }

    let mut seen: HashSet<OsString> = HashSet::new();
    let mut files: Vec<PathBuf> = Vec::new();
    for f in tracked {
        if f.is_empty() {
            continue;
        }
        if let Some(root) = &staged_root {
            let dest = root.join(&f);
            let parent = dest.parent().unwrap_or(root);
            fs::create_dir_all(parent)
                .map_err(|_| "cannot create staged path dir".to_string())?;
            let mut show_arg = OsString::from(":");
            show_arg.push(&f);
            let show = Command::new("git")
                .arg("show")
                .arg(&show_arg)
                .env("ALL_MODE", all_flag)
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .output();
            let show_ok = match show {
                Ok(out) if out.status.success() => fs::write(&dest, &out.stdout).is_ok(),
                _ => false,
            };
            if !show_ok {
                return Err(format!("git show :{} failed", lossy(&f)));
            }
            if seen.contains(&f) {
                continue;
            }
            seen.insert(f);
            files.push(dest);
        } else {
            let path = PathBuf::from(&f);
            if !path.is_file() {
                continue;
            }
            if seen.contains(&f) {
                continue;
            }
            seen.insert(f);
            files.push(path);
        }
    }
    for f in untracked {
        if f.is_empty() {
            continue;
        }
        let path = PathBuf::from(&f);
        if !path.is_file() {
            continue;
        }
        if seen.contains(&f) {
            continue;
        }
        seen.insert(f);
        files.push(path);
    }

    let env_exclude = env::var_os("MD_LINT_EXCLUDE");
    let excludes: Vec<Vec<u8>> = if all && env_exclude.is_none() {
        Vec::new()
    } else {
        let raw: Vec<u8> = match &env_exclude {
            Some(v) if !v.is_empty() => os_bytes(v).to_vec(),
            _ => DEFAULT_EXCLUDES.as_bytes().to_vec(),
        };
        raw.split(|&b| b == b':').map(|part| part.to_vec()).collect()
    };
    if !excludes.is_empty() {
        files.retain(|f| {
            let bytes = os_bytes(f.as_os_str());
            #[cfg(unix)]
            let base_name = bytes.rsplit(|&b| b == b'/').next().unwrap_or(&[]);
            #[cfg(not(unix))]
            let base_name = bytes
                .rsplit(|&b| b == b'/' || b == b'\\')
                .next()
                .unwrap_or(&[]);
            !excludes
                .iter()
                .any(|x| !x.is_empty() && x.as_slice() == base_name)
        });
    }
    if files.is_empty() {
        return Ok(0);
    }

    let version: OsString =
        env_nonempty("MARKDOWNLINT_VERSION").unwrap_or_else(|| OsString::from(DEFAULT_VERSION));
    let mut pin = OsString::from("markdownlint-cli@");
    pin.push(&version);
    let pin_version = os_bytes(&version).to_vec();

    if !find_in_path("npx") {
        return Err("npx is not available".to_string());
    }
    let probe = Command::new("npx")
        .arg("--yes")
        .arg(&pin)
        .arg("--version")
        .env("ALL_MODE", all_flag)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output();
    let probe = match probe {
        Ok(out) if out.status.success() => out,
        _ => return Err("markdownlint is not runnable via npx".to_string()),
    };
    let found = first_semver(&probe.stdout);
    if found.as_deref() != Some(pin_version.as_slice()) {
        return Err("markdownlint version mismatch".to_string());
    }

    let out_path = tmp.path().join("markdownlint.out");
    let stdout_file = fs::File::create(&out_path)
        .map_err(|_| "markdownlint execution failed".to_string())?;
    let stderr_file = stdout_file
        .try_clone()
        .map_err(|_| "markdownlint execution failed".to_string())?;
    let status = Command::new("npx")
        .arg("--yes")
        .arg(&pin)
        .args(&files)
        .env("ALL_MODE", all_flag)
        .stdout(Stdio::from(stdout_file))
        .stderr(Stdio::from(stderr_file))
        .status();
    if let Ok(s) = status {
        if s.success() {
            println!("markdownlint: {} file(s) clean", files.len());
            return Ok(0);
        }
    }
    let raw = fs::read(&out_path).map_err(|_| "markdownlint execution failed".to_string())?;
    let findings = parse_findings(&raw, &prefix);
    if findings.is_empty() {
        return Err("markdownlint execution failed".to_string());
    }
    let stdout = io::stdout();
    let mut handle = stdout.lock();
    for line in &findings {
        handle
            .write_all(line)
            .map_err(|_| "markdownlint execution failed".to_string())?;
        handle
            .write_all(b"\n")
            .map_err(|_| "markdownlint execution failed".to_string())?;
    }
    Ok(1)
}

fn main() -> ExitCode {
    let repo = resolve_repo_root();
    if env::set_current_dir(&repo).is_err() {
        return ExitCode::from(1);
    }
    let tmp = match TempDir::new() {
        Some(dir) => dir,
        None => {
            eprintln!("FAIL: mktemp -d failed");
            return ExitCode::from(1);
        }
    };
    let code = match run(&tmp) {
        Ok(code) => code,
        Err(message) => {
            eprintln!("FAIL: {message}");
            1
        }
    };
    drop(tmp);
    ExitCode::from(code as u8)
}
