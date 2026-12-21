#![forbid(unsafe_code)]

use std::env;
use std::ffi::OsString;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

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
                .and_then(Path::parent)
                .and_then(Path::parent)
            {
                return root.to_path_buf();
            }
        }
    }
    let source = PathBuf::from(file!());
    if source.is_absolute() {
        if let Some(root) = source
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
        {
            return root.to_path_buf();
        }
    }
    let cwd = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let mut cursor: Option<&Path> = Some(cwd.as_path());
    while let Some(dir) = cursor {
        if dir.join(".git").exists()
            || (dir.join("ci/scripts").is_dir() && dir.join("Makefile").is_file())
        {
            return dir.to_path_buf();
        }
        cursor = dir.parent();
    }
    cwd
}

fn is_posix_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\x0b' | '\x0c' | '\r')
}

fn is_full_sha(value: &str) -> bool {
    value.len() == 40 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn parse_uses(line: &str) -> Option<(&str, &str)> {
    let mut rest = line;
    while let Some(c) = rest.chars().next() {
        if is_posix_space(c) {
            rest = &rest[c.len_utf8()..];
        } else {
            break;
        }
    }
    if let Some(stripped) = rest.strip_prefix('-') {
        rest = stripped;
    }
    while let Some(c) = rest.chars().next() {
        if is_posix_space(c) {
            rest = &rest[c.len_utf8()..];
        } else {
            break;
        }
    }
    let mut rest = rest.strip_prefix("uses:")?;
    while let Some(c) = rest.chars().next() {
        if is_posix_space(c) {
            rest = &rest[c.len_utf8()..];
        } else {
            break;
        }
    }
    let mut token_start = 0usize;
    for (index, c) in rest.char_indices() {
        if is_posix_space(c) || c == '#' {
            token_start = index;
            break;
        }
        token_start = index + c.len_utf8();
    }
    let token = &rest[..token_start];
    if token.is_empty() {
        return None;
    }
    let bytes = token.as_bytes();
    let mut at = None;
    for index in (0..bytes.len()).rev() {
        if bytes[index] == b'@' && index > 0 && index + 1 < bytes.len() {
            at = Some(index);
            break;
        }
    }
    let at = at?;
    Some((&token[..at], &token[at + 1..]))
}

fn is_blank_line(line: &str) -> bool {
    line.chars().all(is_posix_space)
}

fn is_comment_line(line: &str) -> bool {
    let trimmed = line.trim_start_matches(is_posix_space);
    trimmed.starts_with('#')
}

fn find_40_hex(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    if bytes.len() < 40 {
        return None;
    }
    for start in 0..=bytes.len() - 40 {
        if bytes[start..start + 40]
            .iter()
            .all(|byte| byte.is_ascii_hexdigit())
        {
            return Some(text[start..start + 40].to_string());
        }
    }
    None
}

fn find_pin_record(lines: &[&str], uses_index: usize, reference: &str) -> Option<String> {
    let pattern = format!("refs/tags/{}", reference);
    let mut index = uses_index as isize - 1;
    while index >= 0 {
        let previous = lines[index as usize];
        if is_blank_line(previous) {
            index -= 1;
            continue;
        }
        if !is_comment_line(previous) {
            break;
        }
        if let Some(pos) = previous.find(&pattern) {
            let tail = &previous[pos + pattern.len()..];
            let boundary_ok = match tail.chars().next() {
                Some(c) => {
                    !(c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
                }
                None => false,
            };
            if boundary_ok {
                if let Some(expected) = find_40_hex(tail) {
                    return Some(expected);
                }
            }
        }
        index -= 1;
    }
    None
}

fn split_lines_bash(text: &str) -> Vec<&str> {
    if text.is_empty() {
        return Vec::new();
    }
    let mut lines: Vec<&str> = text.split('\n').collect();
    if text.ends_with('\n') {
        lines.pop();
    }
    lines
}

fn path_has_executable(name: &str) -> bool {
    let Some(path) = env::var_os("PATH") else {
        return false;
    };
    for dir in env::split_paths(&path) {
        let candidate = dir.join(name);
        if let Ok(meta) = fs::metadata(&candidate) {
            if meta.is_file() {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    if meta.permissions().mode() & 0o111 == 0 {
                        continue;
                    }
                }
                return true;
            }
        }
    }
    false
}

#[derive(Debug)]
enum Json {
    Null,
    Bool(bool),
    Number(String),
    Str(String),
    Array,
    Object(Vec<(String, Json)>),
}

impl Json {
    fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Object(entries) => entries
                .iter()
                .rev()
                .find(|(name, _)| name == key)
                .map(|(_, value)| value),
            _ => None,
        }
    }
}

struct JsonParser<'a> {
    input: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            input,
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b' ' | b'\t' | b'\n' | b'\r' => self.pos += 1,
                _ => break,
            }
        }
    }

    fn parse_value(&mut self) -> Option<Json> {
        self.skip_ws();
        if self.pos >= self.bytes.len() {
            return None;
        }
        match self.bytes[self.pos] {
            b'{' => self.parse_object(),
            b'[' => self.parse_array(),
            b'"' => self.parse_string().map(Json::Str),
            b't' => {
                self.expect_literal("true")?;
                Some(Json::Bool(true))
            }
            b'f' => {
                self.expect_literal("false")?;
                Some(Json::Bool(false))
            }
            b'n' => {
                self.expect_literal("null")?;
                Some(Json::Null)
            }
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => None,
        }
    }

    fn expect_literal(&mut self, literal: &str) -> Option<()> {
        if self.input[self.pos..].starts_with(literal) {
            self.pos += literal.len();
            Some(())
        } else {
            None
        }
    }

    fn parse_object(&mut self) -> Option<Json> {
        self.pos += 1;
        let mut entries = Vec::new();
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b'}') {
            self.pos += 1;
            return Some(Json::Object(entries));
        }
        loop {
            self.skip_ws();
            if self.bytes.get(self.pos) != Some(&b'"') {
                return None;
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.bytes.get(self.pos) != Some(&b':') {
                return None;
            }
            self.pos += 1;
            let value = self.parse_value()?;
            entries.push((key, value));
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(&b',') => self.pos += 1,
                Some(&b'}') => {
                    self.pos += 1;
                    return Some(Json::Object(entries));
                }
                _ => return None,
            }
        }
    }

    fn parse_array(&mut self) -> Option<Json> {
        self.pos += 1;
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b']') {
            self.pos += 1;
            return Some(Json::Array);
        }
        loop {
            self.parse_value()?;
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(&b',') => self.pos += 1,
                Some(&b']') => {
                    self.pos += 1;
                    return Some(Json::Array);
                }
                _ => return None,
            }
        }
    }

    fn parse_string(&mut self) -> Option<String> {
        if self.bytes.get(self.pos) != Some(&b'"') {
            return None;
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let byte = self.bytes[self.pos];
            match byte {
                b'"' => {
                    self.pos += 1;
                    return Some(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let escape = *self.bytes.get(self.pos)?;
                    self.pos += 1;
                    match escape {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let first = self.parse_hex4()?;
                            let code = if (0xD800..=0xDBFF).contains(&first) {
                                if self.bytes.get(self.pos) != Some(&b'\\')
                                    || self.bytes.get(self.pos + 1) != Some(&b'u')
                                {
                                    return None;
                                }
                                self.pos += 2;
                                let second = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&second) {
                                    return None;
                                }
                                0x10000
                                    + (((first as u32 - 0xD800) << 10)
                                        | (second as u32 - 0xDC00))
                            } else if (0xDC00..=0xDFFF).contains(&first) {
                                return None;
                            } else {
                                first as u32
                            };
                            out.push(char::from_u32(code)?);
                        }
                        _ => return None,
                    }
                }
                0x00..=0x1f => return None,
                _ => {
                    let ch = self.input[self.pos..].chars().next()?;
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
        None
    }

    fn parse_hex4(&mut self) -> Option<u16> {
        if self.pos + 4 > self.bytes.len() {
            return None;
        }
        let mut value: u16 = 0;
        for _ in 0..4 {
            let digit = self.bytes[self.pos];
            let nibble = match digit {
                b'0'..=b'9' => digit - b'0',
                b'a'..=b'f' => digit - b'a' + 10,
                b'A'..=b'F' => digit - b'A' + 10,
                _ => return None,
            };
            value = (value << 4) | nibble as u16;
            self.pos += 1;
        }
        Some(value)
    }

    fn parse_number(&mut self) -> Option<Json> {
        let start = self.pos;
        if self.bytes.get(self.pos) == Some(&b'-') {
            self.pos += 1;
        }
        match self.bytes.get(self.pos) {
            Some(&b'0') => self.pos += 1,
            Some(&(b'1'..=b'9')) => {
                self.pos += 1;
                while matches!(self.bytes.get(self.pos), Some(&(b'0'..=b'9'))) {
                    self.pos += 1;
                }
            }
            _ => return None,
        }
        if self.bytes.get(self.pos) == Some(&b'.') {
            self.pos += 1;
            if !matches!(self.bytes.get(self.pos), Some(&(b'0'..=b'9'))) {
                return None;
            }
            while matches!(self.bytes.get(self.pos), Some(&(b'0'..=b'9'))) {
                self.pos += 1;
            }
        }
        if matches!(self.bytes.get(self.pos), Some(&b'e' | &b'E')) {
            self.pos += 1;
            if matches!(self.bytes.get(self.pos), Some(&b'+' | &b'-')) {
                self.pos += 1;
            }
            if !matches!(self.bytes.get(self.pos), Some(&(b'0'..=b'9'))) {
                return None;
            }
            while matches!(self.bytes.get(self.pos), Some(&(b'0'..=b'9'))) {
                self.pos += 1;
            }
        }
        Some(Json::Number(self.input[start..self.pos].to_string()))
    }
}

fn parse_json(input: &str) -> Option<Json> {
    let mut parser = JsonParser::new(input);
    let value = parser.parse_value()?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return None;
    }
    Some(value)
}

fn value_text(value: &Json) -> Option<String> {
    match value {
        Json::Str(text) => Some(text.clone()),
        Json::Number(number) => Some(number.clone()),
        Json::Bool(flag) => Some(if *flag {
            "True".to_string()
        } else {
            "False".to_string()
        }),
        Json::Null => Some("None".to_string()),
        Json::Array | Json::Object(_) => None,
    }
}

fn split_read_two(text: &str) -> (String, String) {
    let line = text.split('\n').next().unwrap_or("");
    let trimmed = line.trim_matches(|c| c == ' ' || c == '\t');
    if trimmed.is_empty() {
        return (String::new(), String::new());
    }
    let mut first_end = 0usize;
    for (index, c) in trimmed.char_indices() {
        if c == ' ' || c == '\t' {
            first_end = index;
            break;
        }
        first_end = index + c.len_utf8();
    }
    let first = trimmed[..first_end].to_string();
    let remainder = trimmed[first_end..].trim_start_matches(|c| c == ' ' || c == '\t');
    (first, remainder.to_string())
}

fn parse_ref_object(input: &str) -> Option<(String, String)> {
    let data = parse_json(input)?;
    let object = data.get("object")?;
    if !matches!(object, Json::Object(_)) {
        return None;
    }
    let sha = value_text(object.get("sha")?)?;
    let obj_type = match object.get("type") {
        Some(value) => value_text(value)?,
        None => String::new(),
    };
    let printed = format!("{} {}", sha, obj_type);
    Some(split_read_two(&printed))
}

fn parse_tag_object(input: &str) -> Option<String> {
    let data = parse_json(input)?;
    let object = data.get("object")?;
    if !matches!(object, Json::Object(_)) {
        return None;
    }
    let sha = value_text(object.get("sha")?)?;
    let mut printed = format!("{}\n", sha);
    while printed.ends_with('\n') {
        printed.pop();
    }
    Some(printed)
}

fn curl_args(url: &str, auth: bool, with_status: bool) -> Vec<String> {
    let mut args: Vec<String> = vec![
        if with_status { "-sSL" } else { "-fsSL" }.to_string(),
        "--proto".to_string(),
        "=https".to_string(),
        "--tlsv1.2".to_string(),
        "--connect-timeout".to_string(),
        "10".to_string(),
        "--max-time".to_string(),
        "30".to_string(),
        "-H".to_string(),
        "Accept: application/vnd.github+json".to_string(),
        "-H".to_string(),
        "X-GitHub-Api-Version: 2022-11-28".to_string(),
    ];
    if auth {
        args.push("-K".to_string());
        args.push("-".to_string());
    }
    if with_status {
        args.push("-w".to_string());
        args.push("\n%{http_code}".to_string());
    }
    args.push(url.to_string());
    args
}

fn exit_status_code(status: &std::process::ExitStatus) -> i32 {
    if let Some(code) = status.code() {
        return code;
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(signal) = status.signal() {
            return 128 + signal;
        }
    }
    1
}

fn run_curl(args: &[String], auth_config: Option<&str>) -> Result<Vec<u8>, i32> {
    let mut command = Command::new("curl");
    command.args(args);
    command.stdout(Stdio::piped());
    command.stderr(Stdio::null());
    if auth_config.is_some() {
        command.stdin(Stdio::piped());
    } else {
        command.stdin(Stdio::null());
    }
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(_) => return Err(127),
    };
    if let Some(config) = auth_config {
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(config.as_bytes());
            let _ = stdin.write_all(b"\n");
            let _ = stdin.flush();
        }
    }
    match child.wait_with_output() {
        Ok(output) => {
            let rc = exit_status_code(&output.status);
            if rc != 0 {
                Err(rc)
            } else {
                Ok(output.stdout)
            }
        }
        Err(_) => Err(127),
    }
}

fn api_get(url: &str, auth_config: Option<&str>) -> Result<String, i32> {
    let args = curl_args(url, auth_config.is_some(), false);
    let stdout = run_curl(&args, auth_config)?;
    let text = String::from_utf8_lossy(&stdout);
    Ok(text.trim_end_matches('\n').to_string())
}

fn api_ref_get(url: &str, auth_config: Option<&str>) -> Result<(String, String), i32> {
    let args = curl_args(url, auth_config.is_some(), true);
    let stdout = run_curl(&args, auth_config)?;
    let mut raw = String::from_utf8_lossy(&stdout).into_owned();
    while raw.ends_with('\n') {
        raw.pop();
    }
    let (code, body) = match raw.rfind('\n') {
        Some(index) => (raw[index + 1..].to_string(), raw[..index].to_string()),
        None => (raw.clone(), raw),
    };
    let mut combined = format!("{}\n{}", code, body);
    while combined.ends_with('\n') {
        combined.pop();
    }
    if let Some(index) = combined.find('\n') {
        Ok((combined[..index].to_string(), combined[index + 1..].to_string()))
    } else {
        Ok((combined.clone(), combined))
    }
}

fn resolve_current_sha(
    owner: &str,
    repo_name: &str,
    reference: &str,
    auth_config: Option<&str>,
) -> Result<String, i32> {
    let base = format!(
        "https://api.github.com/repos/{}/{}/git/ref",
        owner, repo_name
    );
    let (code, body) = api_ref_get(&format!("{}/tags/{}", base, reference), auth_config)?;
    let response = if code == "404" {
        let (_head_code, head_body) =
            api_ref_get(&format!("{}/heads/{}", base, reference), auth_config)?;
        head_body
    } else {
        body
    };
    let (mut sha, obj_type) = parse_ref_object(&response).ok_or(1)?;
    if obj_type == "tag" {
        let tag_url = format!(
            "https://api.github.com/repos/{}/{}/git/tags/{}",
            owner, repo_name, sha
        );
        let tag_body = api_get(&tag_url, auth_config)?;
        sha = parse_tag_object(&tag_body).ok_or(1)?;
    }
    Ok(sha)
}

fn build_auth_config() -> Option<String> {
    let mut raw = None;
    if let Some(value) = env::var_os("GITHUB_TOKEN") {
        let text = value.to_string_lossy().into_owned();
        if !text.is_empty() {
            raw = Some(text);
        }
    }
    if raw.is_none() {
        if let Some(value) = env::var_os("GH_TOKEN") {
            let text = value.to_string_lossy().into_owned();
            if !text.is_empty() {
                raw = Some(text);
            }
        }
    }
    let raw = raw?;
    let mut escaped = String::new();
    for c in raw.chars() {
        match c {
            '\r' | '\n' => {}
            '\\' => escaped.push_str("\\\\"),
            '"' => escaped.push_str("\\\""),
            other => escaped.push(other),
        }
    }
    Some(format!(
        "header = \"Authorization: Bearer {}\"",
        escaped
    ))
}

fn run() -> i32 {
    let args: Vec<OsString> = env::args_os().skip(1).collect();
    let mut offline = match env::var_os("WORKFLOW_PINS_OFFLINE") {
        Some(value) => matches!(
            value.to_string_lossy().as_ref(),
            "1" | "true" | "TRUE" | "yes" | "YES" | "on" | "ON"
        ),
        None => false,
    };

    if args.len() > 1 {
        eprintln!("FAIL BAD_USAGE expected at most one argument (--offline)");
        return 1;
    }
    if args.len() == 1 {
        if args[0].to_str() == Some("--offline") {
            offline = true;
        } else {
            eprintln!("FAIL BAD_USAGE unknown argument");
            return 1;
        }
    }

    if !offline && !path_has_executable("curl") {
        eprintln!("FAIL API_RESOLVE_FAILED curl is required for online verification");
        return 1;
    }

    let root = repo_root();
    let workflow_dir = root.join(".github").join("workflows");
    let mut names: Vec<(String, bool)> = Vec::new();
    if let Ok(entries) = fs::read_dir(&workflow_dir) {
        for entry in entries.flatten() {
            let file_name = entry.file_name();
            let name = file_name.to_string_lossy().into_owned();
            if name.starts_with('.') {
                continue;
            }
            if name.ends_with(".yml") {
                names.push((name, false));
            } else if name.ends_with(".yaml") {
                names.push((name, true));
            }
        }
    }
    names.sort_by(|left, right| left.1.cmp(&right.1).then_with(|| left.0.cmp(&right.0)));
    if names.is_empty() {
        eprintln!("FAIL NO_WORKFLOW_FILES");
        return 1;
    }

    let auth_config = build_auth_config();
    let mut checked: usize = 0;
    let mut failed: usize = 0;
    let mut unverified: usize = 0;

    for (name, _) in names {
        let workflow_rel = format!(".github/workflows/{}", name);
        let workflow_path = root.join(&workflow_rel);
        let bytes = match fs::read(&workflow_path) {
            Ok(bytes) => bytes,
            Err(_) => {
                eprintln!("FAIL WORKFLOW_READ_FAILED {}", workflow_rel);
                failed += 1;
                continue;
            }
        };
        let text = String::from_utf8_lossy(&bytes);
        let lines = split_lines_bash(&text);
        for (index, line) in lines.iter().enumerate() {
            let Some((spec, reference)) = parse_uses(line) else {
                continue;
            };
            if is_full_sha(reference) {
                continue;
            }
            let location = format!("{}:{}", workflow_rel, index + 1);
            let Some((owner, rest)) = spec.split_once('/') else {
                eprintln!(
                    "FAIL PIN_RECORD_MALFORMED {} owner/repo not resolvable",
                    location
                );
                failed += 1;
                continue;
            };
            let repo_name = rest.split('/').next().unwrap_or("");
            if owner.is_empty() || repo_name.is_empty() {
                eprintln!(
                    "FAIL PIN_RECORD_MALFORMED {} owner/repo not resolvable",
                    location
                );
                failed += 1;
                continue;
            }
            let expected = find_pin_record(&lines, index, reference);
            checked += 1;
            let Some(expected) = expected else {
                if offline {
                    eprintln!(
                        "WARN UNVERIFIED {} {} PIN_RECORD_MISSING (API skipped)",
                        location, spec
                    );
                    unverified += 1;
                } else {
                    eprintln!("FAIL PIN_RECORD_MISSING {} {}", location, spec);
                    failed += 1;
                }
                continue;
            };
            if offline {
                eprintln!(
                    "WARN UNVERIFIED {} {} expected={} (API skipped)",
                    location, spec, expected
                );
                unverified += 1;
                continue;
            }
            let current = match resolve_current_sha(
                owner,
                repo_name,
                reference,
                auth_config.as_deref(),
            ) {
                Ok(current) => current,
                Err(rc) => {
                    match rc {
                        6 | 7 | 28 | 35 => {
                            eprintln!(
                                "WARN UNVERIFIED {} {} network unreachable (rc={}); API skipped",
                                location, spec, rc
                            );
                            unverified += 1;
                        }
                        _ => {
                            eprintln!(
                                "FAIL API_RESOLVE_FAILED {} {} (rc={})",
                                location, spec, rc
                            );
                            failed += 1;
                        }
                    }
                    continue;
                }
            };
            if !is_full_sha(&current) {
                eprintln!(
                    "FAIL API_RESOLVE_FAILED {} {} unexpected SHA format",
                    location, spec
                );
                failed += 1;
                continue;
            }
            let expected_lc = expected.to_ascii_lowercase();
            let current_lc = current.to_ascii_lowercase();
            if expected_lc != current_lc {
                eprintln!(
                    "FAIL SHA_MISMATCH {} {} expected={} current={}",
                    location, spec, expected_lc, current_lc
                );
                failed += 1;
            } else {
                println!("OK {} {}", location, spec);
            }
        }
    }

    println!(
        "== workflow pins: checked={} failed={} unverified={} ==",
        checked, failed, unverified
    );
    if failed > 0 {
        1
    } else {
        0
    }
}

fn main() -> ExitCode {
    ExitCode::from(run() as u8)
}
