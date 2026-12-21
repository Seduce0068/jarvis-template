#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

const ASSIGNMENT_KEYS: [&str; 10] = [
    "BWS_ACCESS_TOKEN",
    "OP_SERVICE_ACCOUNT_TOKEN",
    "GITHUB_TOKEN",
    "GRAFANA_CLOUD_TOKEN",
    "PASSWORD",
    "API_KEY",
    "ACCESS_TOKEN",
    "SECRET",
    "PRIVATE_KEY",
    "CLIENT_SECRET",
];

const SAFE_PATHS: [&str; 6] = [
    "ci/scripts/secret_scan.py",
    "infra/config/pii_patterns.toml",
    "AGENTS.md",
    "ci/review-gate.yml",
    "infra/README.md",
    "rust/jarvis-context/src/pii.rs",
];

const ERR_NO_ROOT: &str = "ERROR: cannot determine repo root from script path";
const ERR_INDEX_MISMATCH: &str = "ERROR: scan set/index mismatch";

const PEM_PREFIX: &str = "-----BEGIN ";
const PEM_SUFFIX: &str = concat!("PRIVATE ", "KEY-----");

const PLACEHOLDER_WORDS: [&str; 13] = [
    "changeme",
    "replaceme",
    "replace_me",
    "replace-me",
    "example",
    "placeholder",
    "dummy",
    "redact",
    "template",
    "none",
    "null",
    "todo",
    "tbd",
];

struct Finding {
    path: String,
    lineno: usize,
    key: String,
    kind: &'static str,
}

struct ReadError {
    path: String,
    exc_name: &'static str,
}

fn is_ascii_alnum(c: char) -> bool {
    c.is_ascii_alphanumeric()
}

fn is_word_char(c: char) -> bool {
    c == '_' || c.is_alphanumeric()
}

fn is_py_whitespace(c: char) -> bool {
    c.is_whitespace() || matches!(c, '\u{001c}'..='\u{001f}')
}

fn trim_py(s: &str) -> &str {
    s.trim_matches(is_py_whitespace)
}

fn starts_with_ascii_ci(s: &str, pat: &str) -> bool {
    let mut chars = s.chars();
    for pc in pat.chars() {
        match chars.next() {
            Some(c) if c.eq_ignore_ascii_case(&pc) => {}
            _ => return false,
        }
    }
    true
}

fn starts_with_ascii_ci_at(s: &str, byte_idx: usize, pat: &str) -> bool {
    match s.get(byte_idx..) {
        Some(rest) => starts_with_ascii_ci(rest, pat),
        None => false,
    }
}

fn make_absolute(path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else if let Ok(cwd) = env::current_dir() {
        cwd.join(path)
    } else {
        path.to_path_buf()
    }
}

fn git_toplevel(dir: &Path) -> Option<PathBuf> {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["rev-parse", "--show-toplevel"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let trimmed = text.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(PathBuf::from(trimmed))
    }
}

fn find_root_from_cwd(cwd: &Path) -> Option<PathBuf> {
    for dir in cwd.ancestors() {
        if dir.join(".git").exists() {
            return Some(dir.to_path_buf());
        }
        if dir.join("ci").join("scripts").is_dir() && dir.join("Makefile").is_file() {
            return Some(dir.to_path_buf());
        }
    }
    None
}

fn resolve_repo_root() -> Option<PathBuf> {
    if let Some(value) = env::var_os("JARVIS_REPO_ROOT") {
        if !value.is_empty() {
            return git_toplevel(&make_absolute(Path::new(&value)));
        }
    }
    if let Some(value) = env::var_os("RUST_SCRIPT_PATH") {
        if !value.is_empty() {
            let abs = make_absolute(Path::new(&value));
            if let Some(parent) = abs
                .parent()
                .and_then(|p| p.parent())
                .and_then(|p| p.parent())
            {
                return git_toplevel(parent);
            }
        }
    }
    let script = Path::new(file!());
    if script.is_absolute() {
        if let Some(parent) = script
            .parent()
            .and_then(|p| p.parent())
            .and_then(|p| p.parent())
        {
            return git_toplevel(parent);
        }
    }
    let cwd = env::current_dir().ok()?;
    let candidate = find_root_from_cwd(&cwd).unwrap_or(cwd);
    git_toplevel(&candidate)
}

fn nul_lines(raw: &[u8]) -> Vec<String> {
    raw.split(|&b| b == 0)
        .filter(|item| !item.is_empty())
        .map(|item| String::from_utf8_lossy(item).into_owned())
        .collect()
}

fn git_ls_files(root: &Path, extra: &[&str]) -> Vec<String> {
    let mut cmd = Command::new("git");
    cmd.arg("-C").arg(root).args(["ls-files"]);
    for arg in extra {
        cmd.arg(arg);
    }
    cmd.arg("-z");
    match cmd.output() {
        Ok(out) if out.status.success() => nul_lines(&out.stdout),
        _ => Vec::new(),
    }
}

fn exception_name(err: &std::io::Error) -> &'static str {
    match err.kind() {
        ErrorKind::NotFound => "FileNotFoundError",
        ErrorKind::PermissionDenied => "PermissionError",
        ErrorKind::AlreadyExists => "FileExistsError",
        ErrorKind::BrokenPipe => "BrokenPipeError",
        ErrorKind::ConnectionRefused => "ConnectionRefusedError",
        ErrorKind::ConnectionReset => "ConnectionResetError",
        ErrorKind::ConnectionAborted => "ConnectionAbortedError",
        _ => match err.raw_os_error() {
            Some(20) => "NotADirectoryError",
            Some(21) => "IsADirectoryError",
            Some(13) => "PermissionError",
            Some(2) => "FileNotFoundError",
            _ => "OSError",
        },
    }
}

fn has_private_key(line: &str) -> bool {
    let mut from = 0usize;
    while let Some(pos) = line[from..].find(PEM_PREFIX) {
        let after_prefix = from + pos + PEM_PREFIX.len();
        let rest = &line[after_prefix..];
        let mut idx = 0usize;
        loop {
            if rest[idx..].starts_with(PEM_SUFFIX) {
                return true;
            }
            match rest[idx..].chars().next() {
                Some(c) if c.is_ascii_uppercase() || c == ' ' => idx += c.len_utf8(),
                _ => break,
            }
        }
        from = after_prefix;
    }
    false
}

fn find_assignment(line: &str) -> Option<(&str, &str)> {
    for (idx, _) in line.char_indices() {
        let boundary_ok = idx == 0
            || line[..idx]
                .chars()
                .next_back()
                .map_or(true, |c| !is_word_char(c));
        if !boundary_ok {
            continue;
        }
        for key in ASSIGNMENT_KEYS.iter() {
            if !starts_with_ascii_ci_at(line, idx, key) {
                continue;
            }
            let key_end = idx + key.len();
            if let Some(next) = line[key_end..].chars().next() {
                if is_word_char(next) {
                    continue;
                }
            }
            let after_key = &line[key_end..];
            let mut skipped = 0usize;
            for (off, c) in after_key.char_indices() {
                if is_py_whitespace(c) {
                    skipped = off + c.len_utf8();
                } else {
                    skipped = off;
                    break;
                }
            }
            if skipped >= after_key.len() {
                continue;
            }
            let sep = after_key[skipped..].chars().next()?;
            if sep != ':' && sep != '=' {
                continue;
            }
            let value_start_in_after = skipped + sep.len_utf8();
            let value_rest = &after_key[value_start_in_after..];
            let mut lead = 0usize;
            for (off, c) in value_rest.char_indices() {
                if is_py_whitespace(c) {
                    lead = off + c.len_utf8();
                } else {
                    lead = off;
                    break;
                }
            }
            let group2 = if lead >= value_rest.len() {
                match value_rest.char_indices().last() {
                    Some((last_start, _)) => &value_rest[last_start..],
                    None => continue,
                }
            } else {
                &value_rest[lead..]
            };
            return Some((&line[idx..key_end], group2));
        }
    }
    None
}

fn is_placeholder(value: &str) -> bool {
    if placeholder_word(value) {
        return true;
    }
    placeholder_struct(value)
}

fn placeholder_word(value: &str) -> bool {
    for (idx, _) in value.char_indices() {
        if idx > 0 {
            if let Some(prev) = value[..idx].chars().next_back() {
                if is_ascii_alnum(prev) {
                    continue;
                }
            }
        }
        for word in PLACEHOLDER_WORDS.iter() {
            if !starts_with_ascii_ci_at(value, idx, word) {
                continue;
            }
            let end = idx + word.len();
            if let Some(next) = value[end..].chars().next() {
                if is_ascii_alnum(next) {
                    continue;
                }
            }
            return true;
        }
    }
    false
}

fn placeholder_struct(value: &str) -> bool {
    for (idx, _) in value.char_indices() {
        let boundary_ok = idx == 0
            || value[..idx]
                .chars()
                .next_back()
                .map_or(true, |c| !is_ascii_alnum(c));
        if boundary_ok {
            if starts_with_ascii_ci_at(value, idx, "xxx")
                && {
                    let mut x_end = idx;
                    let mut count = 0usize;
                    for c in value[idx..].chars() {
                        if c.eq_ignore_ascii_case(&'x') {
                            count += 1;
                            x_end += c.len_utf8();
                        } else {
                            break;
                        }
                    }
                    count >= 3
                        && value[x_end..]
                            .chars()
                            .next()
                            .map_or(true, |c| !is_ascii_alnum(c))
                }
            {
                return true;
            }
            if starts_with_ascii_ci_at(value, idx, "your") {
                if let Some(c) = value[idx + 4..].chars().next() {
                    if c == '_' || c == '-' {
                        return true;
                    }
                }
            }
        }
    }
    if value.starts_with('<') {
        if let Some(end) = value[1..].find('>') {
            if end >= 1 {
                return true;
            }
        }
    }
    if value.starts_with("${") {
        return true;
    }
    if starts_with_ascii_ci(value, "op://") {
        return true;
    }
    let mut quote_count = 0usize;
    for c in value.chars() {
        if c == '"' || c == '\'' {
            quote_count += 1;
            if quote_count > 2 {
                return false;
            }
        } else if !is_py_whitespace(c) {
            return false;
        }
    }
    true
}

fn split_comment_and_strip(value: &str) -> &str {
    let stripped = trim_py(value);
    let stripped = stripped.trim_matches(|c| c == '"' || c == '\'');
    let mut ws_run_start: Option<usize> = None;
    for (idx, c) in stripped.char_indices() {
        if is_py_whitespace(c) {
            if ws_run_start.is_none() {
                ws_run_start = Some(idx);
            }
        } else if c == '#' {
            if let Some(start) = ws_run_start {
                return trim_py(&stripped[..start]);
            }
            ws_run_start = None;
        } else {
            ws_run_start = None;
        }
    }
    trim_py(stripped)
}

fn classify(value: &str) -> &'static str {
    let stripped = split_comment_and_strip(value);
    if stripped.is_empty() || stripped.chars().count() < 8 || is_placeholder(stripped) {
        "placeholder"
    } else {
        "VALUE-LIKE"
    }
}

fn splitlines(text: &str) -> Vec<&str> {
    let mut lines = Vec::new();
    let mut start = 0usize;
    let mut iter = text.char_indices().peekable();
    while let Some((idx, c)) = iter.next() {
        let is_break = matches!(
            c,
            '\n' | '\r'
                | '\u{000b}'
                | '\u{000c}'
                | '\u{001c}'
                | '\u{001d}'
                | '\u{001e}'
                | '\u{0085}'
                | '\u{2028}'
                | '\u{2029}'
        );
        if is_break {
            lines.push(&text[start..idx]);
            let mut end = idx + c.len_utf8();
            if c == '\r' {
                if let Some(&(next_idx, '\n')) = iter.peek() {
                    let _ = iter.next();
                    end = next_idx + 1;
                }
            }
            start = end;
        }
    }
    if start < text.len() {
        lines.push(&text[start..]);
    }
    lines
}

fn fail_stderr(message: &str) -> ExitCode {
    eprintln!("{message}");
    ExitCode::from(1)
}

fn main() -> ExitCode {
    let root = match resolve_repo_root() {
        Some(root) => root,
        None => return fail_stderr(ERR_NO_ROOT),
    };
    let tracked = git_ls_files(&root, &[]);
    if tracked.is_empty() {
        return fail_stderr("ERROR: no tracked files to scan");
    }
    let cached = git_ls_files(&root, &["--cached"]);
    if tracked.len() != cached.len() {
        return fail_stderr(ERR_INDEX_MISMATCH);
    }

    let mut findings: Vec<Finding> = Vec::new();
    let mut errors: Vec<ReadError> = Vec::new();

    for path in tracked.iter() {
        let full_path = root.join(path);
        let text = match fs::read(&full_path) {
            Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
            Err(err) => {
                errors.push(ReadError {
                    path: path.clone(),
                    exc_name: exception_name(&err),
                });
                continue;
            }
        };
        let safe = SAFE_PATHS.iter().any(|item| *item == path.as_str());
        for (lineno, line) in splitlines(&text).into_iter().enumerate() {
            let lineno = lineno + 1;
            if has_private_key(line) {
                let kind = if safe {
                    "review (safe path)"
                } else {
                    "VALUE-LIKE"
                };
                findings.push(Finding {
                    path: path.clone(),
                    lineno,
                    key: "PRIVATE_KEY".to_string(),
                    kind,
                });
                continue;
            }
            if let Some((key, value)) = find_assignment(line) {
                let mut kind = classify(value);
                if kind == "VALUE-LIKE" && safe {
                    kind = "review (safe path)";
                }
                findings.push(Finding {
                    path: path.clone(),
                    lineno,
                    key: key.to_string(),
                    kind,
                });
            }
        }
    }

    let value_like_count = findings
        .iter()
        .filter(|finding| finding.kind == "VALUE-LIKE")
        .count();
    for finding in findings.iter() {
        println!(
            "{}:{}: {} -> {}",
            finding.path, finding.lineno, finding.key, finding.kind
        );
    }
    for error in errors.iter() {
        println!(
            " ERROR: could not read {} ({}); value withheld",
            error.path, error.exc_name
        );
    }
    println!(
        " scanned {} tracked files, {} matches, {} read error(s)",
        tracked.len(),
        findings.len(),
        errors.len()
    );
    let mut failed = false;
    if value_like_count > 0 {
        println!(
            " FAIL: {} value-like credential(s); values withheld",
            value_like_count
        );
        failed = true;
    }
    if !errors.is_empty() {
        println!(
            " FAIL: {} tracked file(s) unreadable; scan incomplete",
            errors.len()
        );
        failed = true;
    }
    if failed {
        return ExitCode::from(1);
    }
    println!(" OK: no value-like credentials found");
    ExitCode::from(0)
}
