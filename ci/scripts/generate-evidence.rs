#![forbid(unsafe_code)]
// Pure-Rust port of ci/scripts/generate-evidence.sh.
//
// READ-ONLY by design: derives the evidence `results` counts from
// `cargo test -- --list` / `--list --ignored` and prints a results fragment in
// generation mode. `--check` runs the real suite, compares counts against an
// existing evidence JSON, and prints only CHECK: MATCH / CHECK: MISMATCH.

use std::collections::BTreeMap;
use std::env;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{self, Write};
#[cfg(unix)]
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::{SystemTime, UNIX_EPOCH};

const USAGE: &str = "\
Usage: ci/scripts/generate-evidence.sh <target> [--check evidence/test-run-<YYYYMMDD>-<12hex>.json]
  target: policy | mcp | context | event | ui | core
  --check also RUNS the real suite (not --list) and requires it to pass,
          then compares the derived counts with an existing evidence JSON;
          prints only MATCH / MISMATCH (no values, no results fragment).
";

const POLICY_ARGS: &[&str] = &["test", "--locked", "-p", "jarvis-policy", "--lib"];
const MCP_ARGS: &[&str] = &["test", "--locked", "-p", "jarvis-mcp-gw", "--lib"];
const CONTEXT_ARGS: &[&str] = &["test", "--locked", "-p", "jarvis-context", "--lib"];
const EVENT_ARGS: &[&str] = &["test", "--locked", "-p", "jarvis-event", "--lib"];
const CORE_ARGS: &[&str] = &[
    "test",
    "--locked",
    "-p",
    "jarvis-core",
    "--features",
    "http",
    "--lib",
];
const UI_ARGS: &[&str] = &["test", "--locked"];

fn target_spec(target: &str) -> Option<(&'static str, &'static [&'static str])> {
    match target {
        "policy" => Some(("rust", POLICY_ARGS)),
        "mcp" => Some(("rust", MCP_ARGS)),
        "context" => Some(("rust", CONTEXT_ARGS)),
        "event" => Some(("rust", EVENT_ARGS)),
        "core" => Some(("rust", CORE_ARGS)),
        "ui" => Some(("ui", UI_ARGS)),
        _ => None,
    }
}

fn root_from_script(path: &Path) -> Option<PathBuf> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        env::current_dir().ok()?.join(path)
    };
    absolute
        .parent()?
        .parent()?
        .parent()
        .map(Path::to_path_buf)
}

fn repo_root() -> PathBuf {
    if let Some(value) = env::var_os("JARVIS_REPO_ROOT") {
        if !value.is_empty() {
            return PathBuf::from(value);
        }
    }
    if let Some(value) = env::var_os("RUST_SCRIPT_PATH") {
        if !value.is_empty() {
            if let Some(root) = root_from_script(Path::new(&value)) {
                return root;
            }
        }
    }
    let script = Path::new(file!());
    if script.is_absolute() {
        if let Some(root) = root_from_script(script) {
            return root;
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

fn usage() -> ExitCode {
    let mut err = io::stderr();
    let _ = err.write_all(USAGE.as_bytes());
    ExitCode::from(2)
}

fn fail(code: &str, exit: u8) -> ExitCode {
    let mut err = io::stderr();
    let _ = writeln!(err, "FAIL: {code}");
    ExitCode::from(exit)
}

fn is_valid_evidence_path(value: &str) -> bool {
    let bytes = value.as_bytes();
    let prefix: &[u8] = b"evidence/test-run-";
    if !bytes.starts_with(prefix) {
        return false;
    }
    let rest = &bytes[prefix.len()..];
    if rest.len() != 8 + 1 + 12 + 5 {
        return false;
    }
    if !rest[..8].iter().all(|b| b.is_ascii_digit()) {
        return false;
    }
    if rest[8] != b'-' {
        return false;
    }
    if !rest[9..21]
        .iter()
        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return false;
    }
    &rest[21..] == b".json"
}

struct TempDir {
    path: PathBuf,
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn create_temp_dir() -> io::Result<TempDir> {
    let base = env::temp_dir();
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    for attempt in 0..1000u32 {
        let path = base.join(format!("jarvis-generate-evidence-{pid}-{nanos}-{attempt}"));
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            builder.mode(0o700);
        }
        match builder.create(&path) {
            Ok(()) => return Ok(TempDir { path }),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "temp dir collision",
    ))
}

fn cargo_list(
    repo: &Path,
    workdir: &str,
    cargo_args: &[&str],
    ignored: bool,
) -> Option<Vec<u8>> {
    let mut command = Command::new("cargo");
    command.current_dir(repo.join(workdir));
    for arg in cargo_args.iter().copied() {
        command.arg(arg);
    }
    command.arg("--");
    command.arg("--list");
    if ignored {
        command.arg("--ignored");
    }
    let output = command.output().ok()?;
    if output.status.success() {
        Some(output.stdout)
    } else {
        None
    }
}

fn cargo_actual(repo: &Path, workdir: &str, cargo_args: &[&str]) -> bool {
    let mut command = Command::new("cargo");
    command.current_dir(repo.join(workdir));
    for arg in cargo_args.iter().copied() {
        command.arg(arg);
    }
    match command.output() {
        Ok(output) => output.status.success(),
        Err(_) => false,
    }
}

enum SummaryParse {
    NotSummary,
    Count(u64),
    Overflow,
}

fn strip_bytes<'a>(input: &'a [u8], prefix: &[u8]) -> Option<&'a [u8]> {
    if input.starts_with(prefix) {
        Some(&input[prefix.len()..])
    } else {
        None
    }
}

fn parse_summary_line(line: &str) -> SummaryParse {
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
        i += 1;
    }
    let digits_start = i;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    if i == digits_start {
        return SummaryParse::NotSummary;
    }
    let mut rest = match strip_bytes(&bytes[i..], b" test") {
        Some(value) => value,
        None => return SummaryParse::NotSummary,
    };
    if let Some(value) = strip_bytes(rest, b"s") {
        rest = value;
    }
    rest = match strip_bytes(rest, b", ") {
        Some(value) => value,
        None => return SummaryParse::NotSummary,
    };
    let bench_start = 0;
    let mut bench_end = bench_start;
    while bench_end < rest.len() && rest[bench_end].is_ascii_digit() {
        bench_end += 1;
    }
    if bench_end == bench_start {
        return SummaryParse::NotSummary;
    }
    rest = match strip_bytes(&rest[bench_end..], b" benchmark") {
        Some(value) => value,
        None => return SummaryParse::NotSummary,
    };
    let _ = strip_bytes(rest, b"s");
    match line[digits_start..i].parse::<u64>() {
        Ok(count) => SummaryParse::Count(count),
        Err(_) => SummaryParse::Overflow,
    }
}

fn sum_tests(output: &[u8]) -> Option<u64> {
    let text = String::from_utf8_lossy(output);
    let mut total: u64 = 0;
    for line in text.lines() {
        match parse_summary_line(line) {
            SummaryParse::NotSummary => {}
            SummaryParse::Count(count) => {
                total = total.checked_add(count)?;
            }
            SummaryParse::Overflow => return None,
        }
    }
    Some(total)
}

fn emit_generation(passed: u64, ignored: u64) {
    let text = format!(
        concat!(
            "# LABEL: failed=0 は --list 由来の予測値であり実測ではない。\n",
            "#        --list はテストを実行しないため failing test を検出できない。\n",
            "#        適用前に実 suite を実行し失敗 0 を確認すること（--check は実 run も照合）。\n",
            "results: {{\"passed\": {}, \"failed\": 0, \"skipped\": {}}}\n",
            "notes  : {} passed / 0 failed / {} ignored (cargo --list から機械導出; failed は予測値・実測ではない)\n",
        ),
        passed, ignored, passed, ignored
    );
    let mut out = io::stdout();
    let _ = out.write_all(text.as_bytes());
}

enum Json {
    Int(Option<i128>),
    Object(BTreeMap<String, Json>),
    Other,
}

const JSON_MAX_DEPTH: usize = 256;

struct JsonParser<'a> {
    input: &'a str,
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> JsonParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            input,
            bytes: input.as_bytes(),
            pos: 0,
            depth: 0,
        }
    }

    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_document(&mut self) -> Option<Json> {
        self.skip_ws();
        let value = self.parse_value()?;
        self.skip_ws();
        if self.pos == self.bytes.len() {
            Some(value)
        } else {
            None
        }
    }

    fn parse_value(&mut self) -> Option<Json> {
        let b = *self.bytes.get(self.pos)?;
        match b {
            b'{' => self.parse_object(),
            b'[' => self.parse_array(),
            b'"' => {
                self.parse_string()?;
                Some(Json::Other)
            }
            b't' => {
                self.consume_literal(b"true")?;
                Some(Json::Other)
            }
            b'f' => {
                self.consume_literal(b"false")?;
                Some(Json::Other)
            }
            b'n' => {
                self.consume_literal(b"null")?;
                Some(Json::Other)
            }
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => None,
        }
    }

    fn consume_literal(&mut self, literal: &[u8]) -> Option<()> {
        if self.bytes[self.pos..].starts_with(literal) {
            self.pos += literal.len();
            Some(())
        } else {
            None
        }
    }

    fn parse_object(&mut self) -> Option<Json> {
        if self.depth >= JSON_MAX_DEPTH {
            return None;
        }
        self.depth += 1;
        self.pos += 1;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b'}') {
            self.pos += 1;
            self.depth -= 1;
            return Some(Json::Object(map));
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
            self.skip_ws();
            let value = self.parse_value()?;
            map.insert(key, value);
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    break;
                }
                _ => return None,
            }
        }
        self.depth -= 1;
        Some(Json::Object(map))
    }

    fn parse_array(&mut self) -> Option<Json> {
        if self.depth >= JSON_MAX_DEPTH {
            return None;
        }
        self.depth += 1;
        self.pos += 1;
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b']') {
            self.pos += 1;
            self.depth -= 1;
            return Some(Json::Other);
        }
        loop {
            self.skip_ws();
            self.parse_value()?;
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    break;
                }
                _ => return None,
            }
        }
        self.depth -= 1;
        Some(Json::Other)
    }

    fn parse_hex4(&mut self) -> Option<u16> {
        if self.pos + 4 > self.bytes.len() {
            return None;
        }
        let mut value: u16 = 0;
        for offset in 0..4 {
            let b = self.bytes[self.pos + offset];
            let digit = match b {
                b'0'..=b'9' => b - b'0',
                b'a'..=b'f' => b - b'a' + 10,
                b'A'..=b'F' => b - b'A' + 10,
                _ => return None,
            };
            value = (value << 4) | digit as u16;
        }
        self.pos += 4;
        Some(value)
    }

    fn parse_string(&mut self) -> Option<String> {
        if self.bytes.get(self.pos) != Some(&b'"') {
            return None;
        }
        self.pos += 1;
        let mut out = String::new();
        loop {
            let b = *self.bytes.get(self.pos)?;
            if b == b'"' {
                self.pos += 1;
                return Some(out);
            }
            if b == b'\\' {
                self.pos += 1;
                let esc = *self.bytes.get(self.pos)?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000c}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code = self.parse_hex4()?;
                        if (0xD800..=0xDBFF).contains(&code) {
                            if self.bytes.get(self.pos) == Some(&b'\\')
                                && self.bytes.get(self.pos + 1) == Some(&b'u')
                            {
                                self.pos += 2;
                                let low = self.parse_hex4()?;
                                if (0xDC00..=0xDFFF).contains(&low) {
                                    let scalar = 0x10000
                                        + (((code as u32) - 0xD800) << 10)
                                        + ((low as u32) - 0xDC00);
                                    out.push(char::from_u32(scalar).unwrap_or('\u{fffd}'));
                                } else {
                                    out.push('\u{fffd}');
                                    out.push(char::from_u32(low as u32).unwrap_or('\u{fffd}'));
                                }
                            } else {
                                out.push('\u{fffd}');
                            }
                        } else if (0xDC00..=0xDFFF).contains(&code) {
                            out.push('\u{fffd}');
                        } else {
                            out.push(char::from_u32(code as u32)?);
                        }
                    }
                    _ => return None,
                }
            } else {
                if b < 0x20 {
                    return None;
                }
                let ch = self.input[self.pos..].chars().next()?;
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
    }

    fn parse_number(&mut self) -> Option<Json> {
        let start = self.pos;
        if self.bytes.get(self.pos) == Some(&b'-') {
            self.pos += 1;
        }
        match self.bytes.get(self.pos) {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.bytes.get(self.pos), Some(b'0'..=b'9')) {
                    return None;
                }
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.bytes.get(self.pos), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return None,
        }
        let mut is_float = false;
        if self.bytes.get(self.pos) == Some(&b'.') {
            is_float = true;
            self.pos += 1;
            let frac_start = self.pos;
            while matches!(self.bytes.get(self.pos), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
            if self.pos == frac_start {
                return None;
            }
        }
        if matches!(self.bytes.get(self.pos), Some(b'e') | Some(b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.bytes.get(self.pos), Some(b'+') | Some(b'-')) {
                self.pos += 1;
            }
            let exp_start = self.pos;
            while matches!(self.bytes.get(self.pos), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
            if self.pos == exp_start {
                return None;
            }
        }
        if is_float {
            return Some(Json::Other);
        }
        match self.input[start..self.pos].parse::<i128>() {
            Ok(value) => Some(Json::Int(Some(value))),
            Err(_) => Some(Json::Int(None)),
        }
    }
}

fn strict_int_eq(value: Option<&Json>, expected: u64) -> bool {
    match value {
        Some(Json::Int(Some(actual))) => *actual == i128::from(expected),
        _ => false,
    }
}

fn evidence_matches(path: &Path, passed: u64, ignored: u64) -> bool {
    let text = match fs::read_to_string(path) {
        Ok(value) => value,
        Err(_) => return false,
    };
    let mut parser = JsonParser::new(&text);
    let document = match parser.parse_document() {
        Some(value) => value,
        None => return false,
    };
    let root = match document {
        Json::Object(map) => map,
        _ => return false,
    };
    let results = match root.get("results") {
        Some(Json::Object(map)) => map,
        _ => return false,
    };
    strict_int_eq(results.get("passed"), passed)
        && strict_int_eq(results.get("failed"), 0)
        && strict_int_eq(results.get("skipped"), ignored)
}

fn emit_check(matched: bool) -> ExitCode {
    let mut out = io::stdout();
    let line = if matched {
        "CHECK: MATCH"
    } else {
        "CHECK: MISMATCH"
    };
    let _ = writeln!(out, "{line}");
    if matched {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn run() -> ExitCode {
    let args: Vec<OsString> = env::args_os().skip(1).collect();
    let target = args
        .first()
        .map(|value| value.as_os_str())
        .unwrap_or_else(|| OsStr::new(""));
    let target_str = match target.to_str() {
        Some(value) => value,
        None => return usage(),
    };
    let (workdir, cargo_args) = match target_spec(target_str) {
        Some(value) => value,
        None => return usage(),
    };

    let mut check_file: Option<String> = None;
    if args.len() >= 2 {
        if args[1].as_os_str() != OsStr::new("--check") || args.len() != 3 {
            return usage();
        }
        let value = match args[2].to_str() {
            Some(value) => value,
            None => return fail("BadEvidencePath", 2),
        };
        if !is_valid_evidence_path(value) {
            return fail("BadEvidencePath", 2);
        }
        check_file = Some(value.to_string());
    }

    let repo = repo_root();
    if let Some(path) = &check_file {
        let meta = fs::metadata(repo.join(path));
        if !matches!(meta, Ok(value) if value.is_file()) {
            return fail("EvidenceFileNotFound", 1);
        }
    }

    let _tmpdir = match create_temp_dir() {
        Ok(dir) => dir,
        Err(_) => return fail("TempDirFailed", 1),
    };

    let all_output = match cargo_list(&repo, workdir, cargo_args, false) {
        Some(output) => output,
        None => return fail("CargoListFailed", 1),
    };
    let ignored_output = match cargo_list(&repo, workdir, cargo_args, true) {
        Some(output) => output,
        None => return fail("CargoIgnoredListFailed", 1),
    };

    let total = match sum_tests(&all_output) {
        Some(value) => value,
        None => return fail("BadListSummary", 1),
    };
    let ignored = match sum_tests(&ignored_output) {
        Some(value) => value,
        None => return fail("BadIgnoredSummary", 1),
    };
    if total == 0 || ignored > total {
        return fail("BadTestCount", 1);
    }
    let passed = total - ignored;

    if check_file.is_none() {
        emit_generation(passed, ignored);
        return ExitCode::SUCCESS;
    }

    if !cargo_actual(&repo, workdir, cargo_args) {
        return fail("ActualRunDetectedFailure", 1);
    }
    let path = check_file
        .as_deref()
        .map(|value| repo.join(value))
        .unwrap_or_else(|| repo.clone());
    emit_check(evidence_matches(&path, passed, ignored))
}

fn main() -> ExitCode {
    run()
}
