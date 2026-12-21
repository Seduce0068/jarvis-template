#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

const CURL_STUB: &str = r##"#!/usr/bin/env bash
# Canned curl replacement for the pin-gate regression (never opens a socket).
set -u
url=''
want_code=0
for arg in "$@"; do
  if [ "$arg" = '-w' ]; then
    want_code=1
  fi
  url="$arg"
done
if [ -n "${STUB_LOG:-}" ]; then
  printf '%s\n' "$url" >> "$STUB_LOG"
fi
if [ "${STUB_RC:-0}" != '0' ]; then
  exit "$STUB_RC"
fi
case "$url" in
  */git/tags/*) body="${STUB_TAG_BODY:-}"; code="${STUB_TAG_CODE:-200}" ;;
  */git/ref/tags/*) body="${STUB_REF_BODY:-}"; code="${STUB_REF_CODE:-200}" ;;
  */git/ref/heads/*) body="${STUB_HEAD_BODY:-}"; code="${STUB_HEAD_CODE:-200}" ;;
  *)
    printf 'STUB_UNEXPECTED_URL\n' >&2
    exit 22
    ;;
esac
if [ "$code" = '200' ]; then
  if [ -z "$body" ] || [ ! -r "$body" ]; then
    printf 'STUB_NO_BODY\n' >&2
    exit 22
  fi
  cat "$body"
elif [ -n "$body" ] && [ -r "$body" ]; then
  cat "$body"
fi
# The gate requests the status with -w; emit it the same way curl does.
if [ "$want_code" -eq 1 ]; then
  printf '\n%s' "$code"
fi
exit 0
"##;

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

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn create() -> Option<Self> {
        let base = env::temp_dir();
        let pid = std::process::id();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0);
        for attempt in 0..100 {
            let path = base.join(format!(
                "jarvis-test-workflow-pins-{}-{}-{}",
                pid, nanos, attempt
            ));
            if fs::create_dir(&path).is_ok() {
                return Some(Self { path });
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

fn pstr(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

fn line_matches(pattern: &str, line: &str, anchored: bool) -> bool {
    let mut position = 0usize;
    let mut first = true;
    for part in pattern.split(".*") {
        if part.is_empty() {
            first = false;
            continue;
        }
        if first && anchored {
            if !line[position..].starts_with(part) {
                return false;
            }
            position += part.len();
        } else {
            match line[position..].find(part) {
                Some(found) => position += found + part.len(),
                None => return false,
            }
        }
        first = false;
    }
    true
}

fn grep_q(pattern: &str, text: &str) -> bool {
    let (anchored, body) = match pattern.strip_prefix('^') {
        Some(body) => (true, body),
        None => (false, pattern),
    };
    for line in text.lines() {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line_matches(body, line, anchored) {
            return true;
        }
    }
    false
}

fn make_executable(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut permissions = fs::metadata(path).unwrap().permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(path, permissions).unwrap();
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

fn make_mini(base: &Path, name: &str, mode: &str, commit_sha: &str) -> PathBuf {
    let mini = base.join(name);
    fs::create_dir_all(mini.join("ci/scripts")).unwrap();
    fs::create_dir_all(mini.join(".github/workflows")).unwrap();
    if mode == "empty" {
        return mini;
    }
    let mut content = String::new();
    content.push_str("name: mini\n");
    content.push_str("on: workflow_dispatch\n");
    content.push_str("jobs:\n");
    content.push_str("  gates:\n");
    match mode {
        "record" => {
            content.push_str(&format!("    # refs/tags/v1 -> {}\n", commit_sha));
            content.push_str(
                "    uses: Seduce0068/workflows/.github/workflows/rust-gates.yml@v1\n",
            );
        }
        "missing" => {
            content.push_str(
                "    uses: Seduce0068/workflows/.github/workflows/rust-gates.yml@v1\n",
            );
        }
        "malformed" => {
            content.push_str("    uses: badspec@v1\n");
        }
        "main-missing" => {
            content.push_str(
                "    uses: Seduce0068/workflows/.github/workflows/rust-gates.yml@main\n",
            );
        }
        "main-record" => {
            content.push_str(&format!("    # refs/tags/main -> {}\n", commit_sha));
            content.push_str(
                "    uses: Seduce0068/workflows/.github/workflows/rust-gates.yml@main\n",
            );
        }
        _ => {}
    }
    fs::write(mini.join(".github/workflows/ci.yml"), content).unwrap();
    mini
}

struct Harness {
    gate_bin: PathBuf,
    stub_bin: PathBuf,
    curl_log: PathBuf,
    pins_offline: String,
    case_ref_code: String,
    case_head_body: String,
    case_head_code: String,
    ok: usize,
    bad: usize,
}

impl Harness {
    fn invoke(
        &self,
        mini: &Path,
        ref_body: &str,
        tag_body: &str,
        rc: &str,
        ref_code: &str,
        head_body: &str,
        head_code: &str,
        args: &[&str],
    ) -> std::process::Output {
        let effective_head_body = if head_body.is_empty() {
            ref_body
        } else {
            head_body
        };
        let existing_path = env::var("PATH").unwrap_or_default();
        let path = format!("{}:{}", pstr(&self.stub_bin), existing_path);
        let mut command = Command::new(&self.gate_bin);
        command.args(args);
        command
            .env_remove("GITHUB_TOKEN")
            .env_remove("GH_TOKEN")
            .env("PATH", path)
            .env("WORKFLOW_PINS_OFFLINE", &self.pins_offline)
            .env("STUB_LOG", &self.curl_log)
            .env("STUB_REF_BODY", ref_body)
            .env("STUB_TAG_BODY", tag_body)
            .env("STUB_REF_CODE", ref_code)
            .env("STUB_HEAD_BODY", effective_head_body)
            .env("STUB_HEAD_CODE", head_code)
            .env("STUB_RC", rc)
            .env("JARVIS_REPO_ROOT", mini)
            .stdin(Stdio::null());
        command
            .output()
            .unwrap_or_else(|err| panic!("failed to run gate: {}", err))
    }

    fn check_case(
        &mut self,
        id: &str,
        mini: &Path,
        ref_body: &str,
        tag_body: &str,
        rc: &str,
        expected_exit: i32,
        pattern: &str,
        absent: &str,
        args: &[&str],
    ) {
        let _ = fs::write(&self.curl_log, "");
        let ref_code = if self.case_ref_code.is_empty() {
            "200".to_string()
        } else {
            self.case_ref_code.clone()
        };
        let head_body = self.case_head_body.clone();
        let head_code = if self.case_head_code.is_empty() {
            "200".to_string()
        } else {
            self.case_head_code.clone()
        };
        let output = self.invoke(
            mini,
            ref_body,
            tag_body,
            rc,
            &ref_code,
            &head_body,
            &head_code,
            args,
        );
        let code = output.status.code().unwrap_or(-1);
        let mut combined = String::from_utf8_lossy(&output.stdout).into_owned();
        combined.push('\n');
        combined.push_str(&String::from_utf8_lossy(&output.stderr));
        let mut problem = "";
        if code != expected_exit {
            problem = "EXIT_CODE";
        } else if !grep_q(pattern, &combined) {
            problem = "MISSING_TOKEN";
        } else if !absent.is_empty() && grep_q(absent, &combined) {
            problem = "FORBIDDEN_TOKEN";
        }
        if problem.is_empty() {
            println!("PASS: {}", id);
            self.ok += 1;
        } else {
            println!("FAIL: {} ({}) exit={}", id, problem, code);
            self.bad += 1;
        }
    }

    fn curl_call_count(&self) -> usize {
        fs::read_to_string(&self.curl_log)
            .map(|text| text.lines().count())
            .unwrap_or(0)
    }

    fn curl_log_is_empty(&self) -> bool {
        fs::read_to_string(&self.curl_log)
            .map(|text| text.is_empty())
            .unwrap_or(true)
    }
}

fn run() -> i32 {
    let root = repo_root();
    let gate_source = root.join("ci/scripts/check-workflow-pins.rs");
    let override_bin = env::var_os("JARVIS_WORKFLOW_PINS_BIN")
        .map(PathBuf::from)
        .filter(|path| !path.as_os_str().is_empty());

    if let Some(path) = &override_bin {
        if !path.is_file() {
            println!("FAIL: GATE_MISSING");
            return 1;
        }
    } else if !gate_source.is_file() {
        println!("FAIL: GATE_MISSING");
        return 1;
    }

    let temp = match TempDir::create() {
        Some(temp) => temp,
        None => {
            println!("FAIL: TMP_UNAVAILABLE");
            return 1;
        }
    };
    let tmp = temp.path();
    let responses = tmp.join("responses");
    let stub_bin = tmp.join("bin");
    let curl_log = tmp.join("curl-calls.log");
    fs::create_dir_all(&responses).unwrap();
    fs::create_dir_all(&stub_bin).unwrap();
    fs::write(&curl_log, "").unwrap();

    let gate_bin = if let Some(path) = override_bin {
        path
    } else {
        let bin_dir = tmp.join("gate-bin");
        fs::create_dir_all(&bin_dir).unwrap();
        let bin_path = bin_dir.join("check-workflow-pins");
        let status = Command::new("rustc")
            .arg("--edition")
            .arg("2021")
            .arg("-D")
            .arg("warnings")
            .arg(&gate_source)
            .arg("-o")
            .arg(&bin_path)
            .stdin(Stdio::null())
            .status();
        match status {
            Ok(status) if status.success() => bin_path,
            _ => {
                println!("FAIL: GATE_COMPILE");
                return 1;
            }
        }
    };

    let commit_sha = "a".repeat(40);
    let tag_obj_sha = "b".repeat(40);
    let wrong_sha = "c".repeat(40);

    let light_ref = responses.join("light_ref.json");
    let annot_ref = responses.join("annot_ref.json");
    let annot_tag = responses.join("annot_tag.json");
    let mismatch_ref = responses.join("mismatch_ref.json");
    let not_found = responses.join("not_found.json");
    let bad_json = responses.join("bad_json.txt");
    fs::write(
        &light_ref,
        format!(
            "{{\"object\":{{\"sha\":\"{}\",\"type\":\"commit\"}}}}\n",
            commit_sha
        ),
    )
    .unwrap();
    fs::write(
        &annot_ref,
        format!(
            "{{\"object\":{{\"sha\":\"{}\",\"type\":\"tag\"}}}}\n",
            tag_obj_sha
        ),
    )
    .unwrap();
    fs::write(
        &annot_tag,
        format!("{{\"object\":{{\"sha\":\"{}\"}}}}\n", commit_sha),
    )
    .unwrap();
    fs::write(
        &mismatch_ref,
        format!(
            "{{\"object\":{{\"sha\":\"{}\",\"type\":\"commit\"}}}}\n",
            wrong_sha
        ),
    )
    .unwrap();
    fs::write(&not_found, "{\"message\":\"Not Found\"}\n").unwrap();
    fs::write(&bad_json, "not json\n").unwrap();

    let stub_path = stub_bin.join("curl");
    fs::write(&stub_path, CURL_STUB).unwrap();
    make_executable(&stub_path);

    let mini_record = make_mini(tmp, "mini-record", "record", &commit_sha);
    let mini_missing = make_mini(tmp, "mini-missing", "missing", &commit_sha);
    let mini_malformed = make_mini(tmp, "mini-malformed", "malformed", &commit_sha);
    let mini_empty = make_mini(tmp, "mini-empty", "empty", &commit_sha);
    let mini_main_missing = make_mini(tmp, "mini-main-missing", "main-missing", &commit_sha);
    let mini_main_record = make_mini(tmp, "mini-main-record", "main-record", &commit_sha);

    let mini_prefix = tmp.join("mini_prefix");
    fs::create_dir_all(mini_prefix.join("ci/scripts")).unwrap();
    fs::create_dir_all(mini_prefix.join(".github/workflows")).unwrap();
    fs::write(
        mini_prefix.join(".github/workflows/ci.yml"),
        "jobs:\n  gates:\n    # refs/tags/v1-beta -> 1111111111111111111111111111111111111111\n    uses: Seduce0068/workflows/.github/workflows/rust-gates.yml@v1\n",
    )
    .unwrap();

    let light_ref_s = pstr(&light_ref);
    let annot_ref_s = pstr(&annot_ref);
    let annot_tag_s = pstr(&annot_tag);
    let mismatch_ref_s = pstr(&mismatch_ref);
    let not_found_s = pstr(&not_found);
    let bad_json_s = pstr(&bad_json);

    let mut h = Harness {
        gate_bin,
        stub_bin,
        curl_log: curl_log.clone(),
        pins_offline: String::new(),
        case_ref_code: String::new(),
        case_head_body: String::new(),
        case_head_code: String::new(),
        ok: 0,
        bad: 0,
    };

    h.check_case(
        "lightweight-match",
        &mini_record,
        &light_ref_s,
        &annot_tag_s,
        "0",
        0,
        "^OK ",
        "FAIL",
        &[],
    );
    h.check_case(
        "annotated-follow",
        &mini_record,
        &annot_ref_s,
        &annot_tag_s,
        "0",
        0,
        "^OK ",
        "FAIL",
        &[],
    );
    let annot_calls = h.curl_call_count();
    if annot_calls == 2 {
        println!("PASS: annotated-follow-two-api-calls");
        h.ok += 1;
    } else {
        println!(
            "FAIL: annotated-follow-two-api-calls (calls={})",
            annot_calls
        );
        h.bad += 1;
    }
    h.check_case(
        "sha-mismatch",
        &mini_record,
        &mismatch_ref_s,
        &annot_tag_s,
        "0",
        1,
        "SHA_MISMATCH",
        "",
        &[],
    );
    h.check_case(
        "pin-record-missing",
        &mini_missing,
        &light_ref_s,
        &annot_tag_s,
        "0",
        1,
        "PIN_RECORD_MISSING",
        "",
        &[],
    );
    h.check_case(
        "mutable-main-ref-missing",
        &mini_main_missing,
        &light_ref_s,
        &annot_tag_s,
        "0",
        1,
        "PIN_RECORD_MISSING",
        "",
        &[],
    );
    h.case_ref_code = "404".to_string();
    h.case_head_body = light_ref_s.clone();
    h.check_case(
        "branch-main-record-match",
        &mini_main_record,
        &not_found_s,
        &annot_tag_s,
        "0",
        0,
        "^OK ",
        "FAIL",
        &[],
    );
    h.case_ref_code.clear();
    h.case_head_body.clear();
    let log_text = fs::read_to_string(&h.curl_log).unwrap_or_default();
    if log_text.contains("/git/ref/tags/main") && log_text.contains("/git/ref/heads/main") {
        println!("PASS: branch-main-fallback-both-endpoints");
        h.ok += 1;
    } else {
        println!("FAIL: branch-main-fallback-both-endpoints");
        h.bad += 1;
    }
    h.case_ref_code = "404".to_string();
    h.case_head_body = light_ref_s.clone();
    h.check_case(
        "branch-main-record-missing",
        &mini_main_missing,
        &not_found_s,
        &annot_tag_s,
        "0",
        1,
        "PIN_RECORD_MISSING",
        "",
        &[],
    );
    h.case_ref_code.clear();
    h.case_head_body.clear();
    if h.curl_log_is_empty() {
        println!("PASS: branch-main-record-missing-no-curl");
        h.ok += 1;
    } else {
        println!("FAIL: branch-main-record-missing-no-curl");
        h.bad += 1;
    }
    h.check_case(
        "curl-rc6-unverified",
        &mini_record,
        &light_ref_s,
        &annot_tag_s,
        "6",
        0,
        "network unreachable (rc=6)",
        "API_RESOLVE_FAILED",
        &[],
    );
    h.check_case(
        "curl-rc28-unverified",
        &mini_record,
        &light_ref_s,
        &annot_tag_s,
        "28",
        0,
        "network unreachable (rc=28)",
        "API_RESOLVE_FAILED",
        &[],
    );
    h.check_case(
        "offline-flag",
        &mini_record,
        &light_ref_s,
        &annot_tag_s,
        "0",
        0,
        "UNVERIFIED.*API skipped",
        "FAIL",
        &["--offline"],
    );
    if h.curl_log_is_empty() {
        println!("PASS: offline-flag-no-curl");
        h.ok += 1;
    } else {
        println!("FAIL: offline-flag-no-curl");
        h.bad += 1;
    }
    h.pins_offline = "1".to_string();
    h.check_case(
        "offline-env",
        &mini_record,
        &light_ref_s,
        &annot_tag_s,
        "0",
        0,
        "UNVERIFIED.*API skipped",
        "FAIL",
        &[],
    );
    h.pins_offline.clear();
    if h.curl_log_is_empty() {
        println!("PASS: offline-env-no-curl");
        h.ok += 1;
    } else {
        println!("FAIL: offline-env-no-curl");
        h.bad += 1;
    }
    h.check_case(
        "api-http-error",
        &mini_record,
        &light_ref_s,
        &annot_tag_s,
        "22",
        1,
        "API_RESOLVE_FAILED",
        "",
        &[],
    );
    h.check_case(
        "api-bad-json",
        &mini_record,
        &bad_json_s,
        &annot_tag_s,
        "0",
        1,
        "API_RESOLVE_FAILED",
        "",
        &[],
    );
    h.check_case(
        "no-workflow-files",
        &mini_empty,
        &light_ref_s,
        &annot_tag_s,
        "0",
        1,
        "NO_WORKFLOW_FILES",
        "",
        &[],
    );
    h.check_case(
        "malformed-uses",
        &mini_malformed,
        &light_ref_s,
        &annot_tag_s,
        "0",
        1,
        "PIN_RECORD_MALFORMED",
        "",
        &[],
    );
    h.check_case(
        "bad-usage",
        &mini_record,
        &light_ref_s,
        &annot_tag_s,
        "0",
        1,
        "BAD_USAGE",
        "",
        &["--offline", "--offline"],
    );
    h.check_case(
        "ref-prefix-does-not-match-hyphen",
        &mini_prefix,
        &light_ref_s,
        &annot_tag_s,
        "0",
        1,
        "PIN_RECORD_MISSING",
        "",
        &[],
    );

    println!("result: ok={} fail={}", h.ok, h.bad);
    if h.bad == 0 {
        0
    } else {
        1
    }
}

fn main() -> ExitCode {
    ExitCode::from(run() as u8)
}
