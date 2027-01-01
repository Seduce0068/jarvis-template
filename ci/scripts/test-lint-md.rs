#![forbid(unsafe_code)]

// Regression tests for ci/scripts/lint-md.rs (R5 contract).
//
// All git/npx calls are served by embedded bash stubs on a temporary PATH: no
// network, no production repository access and no real npx invocation. The
// Rust target is exercised from a throwaway mini repository with
// JARVIS_REPO_ROOT=$mini so its repo root resolution lands on the inert tree.
// On case failure only an error code and the case id are printed: captured
// output, file contents and the sentinel value are never echoed.

use std::env;
use std::ffi::{OsStr, OsString};
use std::fs::{self, DirBuilder};
#[cfg(unix)]
use std::os::unix::fs::{symlink, DirBuilderExt, PermissionsExt};
#[cfg(unix)]
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, ExitStatus, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

const SENTINEL: &str = "PROBE_DO_NOT_LEAK";
const BAD_FILE: &str = "docs/bad.md";
const OK_FILE: &str = "docs/ok.md";
const ALL_ONLY_FILE: &str = "docs/all-only.md";
const UNTRACKED_FILE: &str = "docs/untracked.md";
const STAGED_FILE: &str = "docs/staged.md";
const NEWLINE_FILE: &str = "docs/line\nbreak.md";
const MISSING_FILE: &str = "docs/missing.md";

const GIT_STUB: &str = r##"#!/usr/bin/env bash
set -u
if [ -n "${STUB_GIT_LOG:-}" ]; then
  printf '%s\n' "$*" >> "$STUB_GIT_LOG"
fi
if [ "${STUB_GIT_MODE:-}" = fail ]; then
  printf 'git stub failure\n' >&2
  exit 1
fi

if [ -n "${STUB_NUL_DIFF_FILE:-}" ]; then
  for arg in "$@"; do
    if [ "$arg" = diff ]; then
      printf '%s\0' "$STUB_NUL_DIFF_FILE"
      exit 0
    fi
  done
fi

z=0
others=0
verify=0
cmd=''
for arg in "$@"; do
  case "$arg" in
    -z) z=1 ;;
    --others) others=1 ;;
    --verify) verify=1 ;;
    diff) cmd='diff' ;;
    show) cmd='show' ;;
    ls-files|ls-tree) cmd='all' ;;
    rev-parse) cmd='rev-parse' ;;
  esac
done

emit() { # list
  local list="$1" f
  [ -n "$list" ] || return 0
  if [ "$z" -eq 1 ]; then
    while IFS= read -r f; do
      [ -n "$f" ] || continue
      printf '%s\0' "$f"
    done <<< "$list"
  else
    printf '%s\n' "$list"
  fi
}

case "$cmd" in
  rev-parse)
    if [ "$verify" -eq 1 ]; then
      vb="${STUB_VALID_BASE:-HEAD}"
      for arg in "$@"; do
        case "$arg" in -*) continue ;; esac
        if [ "$arg" = "$vb" ] || [ "$arg" = "$vb^{commit}" ]; then
          printf '0123456789abcdef0123456789abcdef01234567\n'
          exit 0
        fi
      done
      printf 'git stub: bad revision\n' >&2
      exit 1
    fi
    for arg in "$@"; do
      if [ "$arg" = '--is-inside-work-tree' ]; then
        printf 'true\n'
        exit 0
      fi
    done
    printf '%s\n' "${STUB_REPO:-.}"
    ;;
  show)
    if [ "${STUB_SHOW_MODE:-}" = fail ]; then
      printf 'git stub: show failure\n' >&2
      exit 1
    fi
    printf '# STAGED_BLOB_MARKER\n\nstaged blob line\n'
    ;;
  all)
    if [ "$others" -eq 1 ]; then
      emit "${STUB_UNTRACKED_FILES:-}"
    elif [ -n "${STUB_ALL_FILES:-}" ]; then
      emit "$STUB_ALL_FILES"
    fi
    ;;
  diff|*)
    emit "${STUB_DIFF_FILES:-}"
    ;;
esac
exit 0
"##;

const NPX_STUB: &str = r##"#!/usr/bin/env bash
set -u
if [ -n "${STUB_NPX_LOG:-}" ]; then
  {
    printf 'CALL:'
    for arg in "$@"; do
      printf ' %q' "$arg"
    done
    printf '\n'
  } >> "$STUB_NPX_LOG"
fi

case "$*" in
  *--version*)
    case "${STUB_NPX_MODE:-ok}" in
      failprobe)
        printf 'npx stub probe failure\n' >&2
        exit 1
        ;;
    esac
    spec=''
    for arg in "$@"; do
      case "$arg" in
        markdownlint-cli@*) spec="${arg#markdownlint-cli@}" ;;
        markdownlint@*) spec="${arg#markdownlint@}" ;;
      esac
    done
    if [ -n "${STUB_PROBE_VERSION:-}" ]; then
      printf '%s\n' "$STUB_PROBE_VERSION"
    else
      printf '%s\n' "$spec"
    fi
    exit 0
    ;;
esac

mdarg=''
for arg in "$@"; do
  case "$arg" in
    *.md) mdarg="$arg"; break ;;
  esac
done
[ -n "$mdarg" ] || mdarg="${STUB_BAD_FILE:-docs/bad.md}"

case "${STUB_NPX_MODE:-ok}" in
  fail127)
    # Simulates "command not found" even though the name exists on PATH.
    printf 'npx: command not found\n' >&2
    exit 127
    ;;
  fail)
    # stderr only, empty stdout, exit 1: exercises the empty-findings die path.
    printf 'markdownlint stub failure\n' >&2
    exit 1
    ;;
  violation|multi)
    # Optional content gate: only report a finding if a passed *.md file
    # actually contains the marker (proves the staged blob was expanded).
    if [ -n "${STUB_REQUIRE_MARKER:-}" ]; then
      found=0
      for arg in "$@"; do
        case "$arg" in
          *.md)
            if grep -qF -- "$STUB_REQUIRE_MARKER" "$arg" 2>/dev/null; then
              found=1
            fi
            ;;
        esac
      done
      [ "$found" -eq 1 ] || exit 0
    fi
    # Real markdownlint-cli writes findings to stderr with a severity word
    # ("error MD013/..."). Mirror that so the gate's stream/severity handling
    # is exercised, not just an idealised stdout stub.
    if [ "${STUB_NPX_MODE:-}" = multi ]; then
      # Multiple findings plus an exact duplicate line: only distinct
      # "path: MDxxxx" pairs may survive, and the sentinel must not leak.
      {
        printf '%s:3:1 error %s/first-line-heading First line [Context: "%s"]\n' \
          "$mdarg" 'MD041' "${STUB_SENTINEL:-PROBE_DO_NOT_LEAK}"
        printf '%s:5:1 error %s/multiple-consecutive-blank-lines Blank lines\n' \
          "$mdarg" 'MD012'
        printf '%s:3:1 error %s/first-line-heading duplicate [Context: "%s"]\n' \
          "$mdarg" 'MD041' "${STUB_SENTINEL:-PROBE_DO_NOT_LEAK}"
        printf '%s:7:1 error %s/line-length Line length\n' \
          "$mdarg" 'MD013'
      } >&2
      exit 1
    fi
    printf '%s:3:1 error %s/first-line-heading First line should be a top-level heading [Context: "%s"]\n' \
      "$mdarg" 'MD041' "${STUB_SENTINEL:-PROBE_DO_NOT_LEAK}" >&2
    exit 1
    ;;
esac
exit 0
"##;

const TOOLS: &[&str] = &[
    "bash",
    "env",
    "dirname",
    "mktemp",
    "awk",
    "sort",
    "rm",
    "cat",
    "grep",
    "head",
    "tail",
    "tr",
    "cut",
    "wc",
    "sed",
    "find",
    "readlink",
    "realpath",
    "chmod",
    "cp",
    "mv",
    "tee",
    "xargs",
    "ls",
    "date",
    "uname",
    "basename",
    "touch",
    "mkdir",
    "ln",
];

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Option<Self> {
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
            let path = base.join(format!(".{tag}-{pid}-{nanos}-{attempt}"));
            let mut builder = DirBuilder::new();
            #[cfg(unix)]
            builder.mode(0o700);
            match builder.create(&path) {
                Ok(()) => return Some(Self { path }),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(_) => return None,
            }
        }
        None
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

fn resolve_target_bin(tmp: &TempDir, gate: &Path) -> Option<PathBuf> {
    if let Some(v) = env_nonempty("JARVIS_LINT_MD_BIN") {
        let path = absolutize(PathBuf::from(v));
        if path.is_file() {
            return Some(path);
        }
        return None;
    }
    let out = tmp.path.join("lint-md");
    let tmpdir = env_nonempty("TMPDIR").unwrap_or_else(|| OsString::from("/tmp"));
    let result = Command::new("rustc")
        .args(["--edition", "2021", "-D", "warnings"])
        .arg(gate)
        .arg("-o")
        .arg(&out)
        .env("TMPDIR", tmpdir)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .output();
    match result {
        Ok(output) if output.status.success() => Some(out),
        _ => None,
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

fn find_executable_in(path_var: &OsStr, name: &str) -> Option<PathBuf> {
    for component in env::split_paths(path_var) {
        let dir = if component.as_os_str().is_empty() {
            PathBuf::from(".")
        } else {
            component
        };
        let candidate = dir.join(name);
        if is_executable(&candidate) {
            return Some(candidate);
        }
        #[cfg(windows)]
        {
            let pathext = env::var_os("PATHEXT")
                .unwrap_or_else(|| OsString::from(".COM;.EXE;.BAT;.CMD"));
            for ext in pathext.to_string_lossy().split(';').filter(|e| !e.is_empty()) {
                let candidate = dir.join(format!("{name}{ext}"));
                if is_executable(&candidate) {
                    return Some(candidate);
                }
            }
        }
    }
    None
}

fn write_executable(path: &Path, content: &[u8]) -> Option<()> {
    fs::write(path, content).ok()?;
    #[cfg(unix)]
    {
        let mut perms = fs::metadata(path).ok()?.permissions();
        perms.set_mode(0o755);
        fs::set_permissions(path, perms).ok()?;
    }
    Some(())
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    if needle.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|window| window == needle)
}

fn line_contains(line: &[u8], needle: &[u8]) -> bool {
    contains_bytes(line, needle)
}

fn any_line(data: &[u8], predicate: impl Fn(&[u8]) -> bool) -> bool {
    data.split(|&b| b == b'\n').any(predicate)
}

fn count_lines(data: &[u8], predicate: impl Fn(&[u8]) -> bool) -> usize {
    data.split(|&b| b == b'\n').filter(|line| predicate(line)).count()
}

fn has_ls_files_or_tree(git_log: &[u8]) -> bool {
    any_line(git_log, |line| {
        line_contains(line, b"ls-files") || line_contains(line, b"ls-tree")
    })
}

fn has_diff_before(git_log: &[u8], base: &[u8]) -> bool {
    any_line(git_log, |line| {
        if let Some(pos) = line.windows(4).position(|w| w == b"diff") {
            let rest = &line[pos + 4..];
            return contains_bytes(rest, base);
        }
        false
    })
}

fn has_z_token(git_log: &[u8]) -> bool {
    any_line(git_log, |line| {
        line.split(|&b| b.is_ascii_whitespace())
            .any(|token| token == b"-z")
    })
}

fn has_staged_call(npx_log: &[u8]) -> bool {
    any_line(npx_log, |line| {
        if let Some(pos) = line.windows(5).position(|w| w == b"CALL:") {
            let rest = &line[pos + 5..];
            return contains_bytes(rest, b"staged/docs/staged.md");
        }
        false
    })
}

fn count_call_lines(npx_log: &[u8]) -> usize {
    count_lines(npx_log, |line| line.starts_with(b"CALL:"))
}

fn count_lines_containing(data: &[u8], needle: &[u8]) -> usize {
    count_lines(data, |line| line_contains(line, needle))
}

struct InvokeResult {
    code: i32,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

impl InvokeResult {
    fn combined(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.stdout.len() + self.stderr.len());
        out.extend_from_slice(&self.stdout);
        out.extend_from_slice(&self.stderr);
        out
    }
}

struct Harness {
    mini: PathBuf,
    bin: PathBuf,
    bin_no_npx: PathBuf,
    host_path: OsString,
    git_log: PathBuf,
    npx_log: PathBuf,
    target_bin: PathBuf,
    md_lint_base: String,
    md_lint_mode: String,
    markdownlint_version: String,
    stub_valid_base: String,
    stub_untracked_files: String,
    stub_nul_diff_file: String,
    stub_probe_version: String,
    stub_show_mode: String,
    stub_require_marker: String,
    path_override: Option<PathBuf>,
    diff_files: String,
    all_files: String,
    ok: usize,
    fail: usize,
}

impl Harness {
    fn new(tmp: &TempDir, target_bin: PathBuf) -> Option<Self> {
        let host_path = env::var_os("PATH").unwrap_or_default();
        let mini = tmp.path.join("mini");
        let bin = tmp.path.join("bin");
        let bin_no_npx = tmp.path.join("bin-no-npx");
        let git_log = tmp.path.join("git-calls.log");
        let npx_log = tmp.path.join("npx-calls.log");

        fs::create_dir_all(mini.join("ci").join("scripts")).ok()?;
        fs::create_dir_all(mini.join("docs")).ok()?;
        fs::create_dir_all(mini.join("src")).ok()?;
        fs::create_dir_all(&bin).ok()?;

        fs::write(mini.join(OK_FILE), b"# ok\n\nclean line\n").ok()?;
        let bad = format!("# bad\n\n{SENTINEL} here\n");
        fs::write(mini.join(BAD_FILE), bad.as_bytes()).ok()?;
        fs::write(mini.join(ALL_ONLY_FILE), b"# all only\n\nclean line\n").ok()?;
        fs::write(mini.join(UNTRACKED_FILE), b"# untracked\n\nclean line\n").ok()?;
        fs::write(
            mini.join(STAGED_FILE),
            b"# staged worktree (clean)\n\nclean line\n",
        )
        .ok()?;
        fs::write(mini.join(NEWLINE_FILE), b"# newline\n\nclean line\n").ok()?;
        fs::write(mini.join("src").join("main.rs"), b"fn main() {}\n").ok()?;

        fs::write(&git_log, b"").ok()?;
        fs::write(&npx_log, b"").ok()?;

        write_executable(&bin.join("git"), GIT_STUB.as_bytes())?;
        write_executable(&bin.join("npx"), NPX_STUB.as_bytes())?;

        fs::create_dir_all(&bin_no_npx).ok()?;
        fs::copy(bin.join("git"), bin_no_npx.join("git")).ok()?;
        #[cfg(unix)]
        {
            let mut perms = fs::metadata(bin_no_npx.join("git")).ok()?.permissions();
            perms.set_mode(0o755);
            fs::set_permissions(bin_no_npx.join("git"), perms).ok()?;
        }

        for tool in TOOLS {
            let dest = bin_no_npx.join(tool);
            if dest.exists() {
                continue;
            }
            if let Some(source) = find_executable_in(&host_path, tool) {
                #[cfg(unix)]
                {
                    let _ = symlink(&source, &dest);
                }
                #[cfg(not(unix))]
                {
                    let _ = fs::copy(&source, &dest);
                }
            }
        }

        Some(Self {
            mini,
            bin,
            bin_no_npx,
            host_path,
            git_log,
            npx_log,
            target_bin,
            md_lint_base: String::new(),
            md_lint_mode: String::new(),
            markdownlint_version: String::new(),
            stub_valid_base: String::from("HEAD"),
            stub_untracked_files: String::new(),
            stub_nul_diff_file: String::new(),
            stub_probe_version: String::new(),
            stub_show_mode: String::new(),
            stub_require_marker: String::new(),
            path_override: None,
            diff_files: String::new(),
            all_files: String::new(),
            ok: 0,
            fail: 0,
        })
    }

    fn reset_overrides(&mut self) {
        self.md_lint_base.clear();
        self.md_lint_mode.clear();
        self.markdownlint_version.clear();
        self.stub_valid_base = String::from("HEAD");
        self.stub_untracked_files.clear();
        self.stub_nul_diff_file.clear();
        self.stub_probe_version.clear();
        self.stub_show_mode.clear();
        self.stub_require_marker.clear();
        self.path_override = None;
    }

    fn truncate_logs(&self) {
        let _ = fs::write(&self.git_log, b"");
        let _ = fs::write(&self.npx_log, b"");
    }

    fn git_log_bytes(&self) -> Vec<u8> {
        fs::read(&self.git_log).unwrap_or_default()
    }

    fn npx_log_bytes(&self) -> Vec<u8> {
        fs::read(&self.npx_log).unwrap_or_default()
    }

    fn invoke(&self, npx_mode: &str, git_mode: &str, args: &[&str]) -> InvokeResult {
        let mut cmd = Command::new(&self.target_bin);
        cmd.args(args);
        cmd.current_dir(&self.mini);
        if let Some(override_path) = &self.path_override {
            cmd.env("PATH", override_path);
        } else {
            let mut use_path = OsString::new();
            use_path.push(&self.bin);
            use_path.push(":");
            use_path.push(&self.host_path);
            cmd.env("PATH", use_path);
        }
        cmd.env("JARVIS_REPO_ROOT", &self.mini);
        cmd.env("STUB_GIT_LOG", &self.git_log);
        cmd.env("STUB_NPX_LOG", &self.npx_log);
        cmd.env("STUB_GIT_MODE", git_mode);
        cmd.env("STUB_NPX_MODE", npx_mode);
        cmd.env("STUB_DIFF_FILES", &self.diff_files);
        cmd.env("STUB_ALL_FILES", &self.all_files);
        cmd.env("STUB_UNTRACKED_FILES", &self.stub_untracked_files);
        cmd.env("STUB_NUL_DIFF_FILE", &self.stub_nul_diff_file);
        cmd.env("STUB_PROBE_VERSION", &self.stub_probe_version);
        cmd.env("STUB_SHOW_MODE", &self.stub_show_mode);
        cmd.env("STUB_REQUIRE_MARKER", &self.stub_require_marker);
        cmd.env("STUB_BAD_FILE", BAD_FILE);
        cmd.env("STUB_REPO", &self.mini);
        cmd.env("STUB_SENTINEL", SENTINEL);
        cmd.env("STUB_VALID_BASE", &self.stub_valid_base);
        cmd.env_remove("MD_LINT_BASE");
        cmd.env_remove("MD_LINT_MODE");
        cmd.env_remove("MARKDOWNLINT_VERSION");
        if !self.md_lint_base.is_empty() {
            cmd.env("MD_LINT_BASE", &self.md_lint_base);
        }
        if !self.md_lint_mode.is_empty() {
            cmd.env("MD_LINT_MODE", &self.md_lint_mode);
        }
        if !self.markdownlint_version.is_empty() {
            cmd.env("MARKDOWNLINT_VERSION", &self.markdownlint_version);
        }
        match cmd.output() {
            Ok(output) => InvokeResult {
                code: status_code(output.status),
                stdout: output.stdout,
                stderr: output.stderr,
            },
            Err(_) => InvokeResult {
                code: 127,
                stdout: Vec::new(),
                stderr: Vec::new(),
            },
        }
    }

    fn check_case(
        &mut self,
        id: &str,
        expected: i32,
        npx_mode: &str,
        git_mode: &str,
        args: &[&str],
    ) {
        self.truncate_logs();
        let result = self.invoke(npx_mode, git_mode, args);
        if result.code != expected {
            println!("FAIL: {id} (EXIT_CODE exit={})", result.code);
            self.fail += 1;
        } else {
            println!("PASS: {id}");
            self.ok += 1;
        }
    }

    fn record_guard(&mut self, passed: bool, id: &str, fail_detail: &str) {
        if passed {
            println!("PASS: {id}");
            self.ok += 1;
        } else {
            println!("FAIL: {id} ({fail_detail})");
            self.fail += 1;
        }
    }

    fn sentinel_guard(&mut self) -> bool {
        self.truncate_logs();
        let result = self.invoke("violation", "diff", &[]);
        if result.code != 1 {
            return false;
        }
        let out = result.combined();
        if contains_bytes(&out, SENTINEL.as_bytes()) {
            return false;
        }
        if contains_bytes(&out, b"First line should be a top-level heading") {
            return false;
        }
        let finding = format!("{BAD_FILE}: MD041");
        contains_bytes(&out, finding.as_bytes())
    }

    fn all_guard(&mut self) -> bool {
        self.diff_files = String::from(BAD_FILE);
        self.all_files = format!("{OK_FILE}\n{ALL_ONLY_FILE}");
        self.truncate_logs();
        let first = self.invoke("ok", "diff", &["--all"]);
        if first.code != 0 {
            return false;
        }
        let git = self.git_log_bytes();
        if !has_ls_files_or_tree(&git) {
            return false;
        }
        let npx = self.npx_log_bytes();
        if !contains_bytes(&npx, OK_FILE.as_bytes()) {
            return false;
        }
        if !contains_bytes(&npx, ALL_ONLY_FILE.as_bytes()) {
            return false;
        }
        self.truncate_logs();
        let second = self.invoke("ok", "diff", &[]);
        if second.code != 0 {
            return false;
        }
        let npx = self.npx_log_bytes();
        if contains_bytes(&npx, ALL_ONLY_FILE.as_bytes()) {
            return false;
        }
        true
    }

    fn multi_guard(&mut self) -> bool {
        self.diff_files = String::from(BAD_FILE);
        self.truncate_logs();
        let result = self.invoke("multi", "diff", &[]);
        if result.code != 1 {
            return false;
        }
        let out = result.combined();
        if contains_bytes(&out, SENTINEL.as_bytes()) {
            return false;
        }
        let count = count_lines(&out, |line| !line.is_empty());
        if count != 3 {
            return false;
        }
        for rule in ["MD041", "MD012", "MD013"] {
            let pattern = format!("{BAD_FILE}: {rule}");
            let matches = count_lines_containing(&out, pattern.as_bytes());
            if matches != 1 {
                return false;
            }
        }
        true
    }

    fn staged_blob_guard(&mut self) -> bool {
        self.truncate_logs();
        let result = self.invoke("violation", "diff", &[]);
        if result.code != 1 {
            return false;
        }
        let git = self.git_log_bytes();
        if !contains_bytes(&git, b"show :docs/staged.md") {
            return false;
        }
        let npx = self.npx_log_bytes();
        if !has_staged_call(&npx) {
            return false;
        }
        let out = result.combined();
        if contains_bytes(&out, SENTINEL.as_bytes()) {
            return false;
        }
        if !contains_bytes(&out, b"docs/staged.md: MD041") {
            return false;
        }
        if contains_bytes(&out, b"/staged/docs/staged.md: MD041") {
            return false;
        }
        true
    }
}

fn status_code(status: ExitStatus) -> i32 {
    match status.code() {
        Some(code) => code,
        None => {
            #[cfg(unix)]
            {
                128 + status.signal().unwrap_or(0)
            }
            #[cfg(not(unix))]
            {
                1
            }
        }
    }
}

fn run_tests(tmp: &TempDir, target_bin: PathBuf) -> Option<usize> {
    let mut h = Harness::new(tmp, target_bin)?;

    h.reset_overrides();

    // 1. No changed Markdown -> exit 0, with npx never called.
    h.diff_files.clear();
    h.check_case("no-changed-md", 0, "ok", "diff", &[]);
    let passed = h.npx_log_bytes().is_empty();
    h.record_guard(passed, "no-changed-md-npx-not-invoked", "NPX_CALL");

    // 2. A changed Markdown file with a lint violation -> exit 1, and the
    //    file is actually handed to npx.
    h.diff_files = String::from(BAD_FILE);
    h.check_case("violation-fails", 1, "violation", "diff", &[]);
    let npx = h.npx_log_bytes();
    let passed = contains_bytes(&npx, BAD_FILE.as_bytes());
    h.record_guard(passed, "violation-fails-npx-got-file", "NPX_ARG_MISSING");

    // 3. All changed Markdown clean -> exit 0.
    h.diff_files = String::from(OK_FILE);
    h.check_case("clean-passes", 0, "ok", "diff", &[]);

    // 4. npx unavailable while work exists -> fail-closed exit 1.
    h.diff_files = String::from(BAD_FILE);
    h.check_case("npx-unavailable-fails-closed", 1, "fail127", "diff", &[]);

    // 5. Sentinel embedded in the offending line must never reach combined
    //    output, and the filtered finding must really be present.
    let passed = h.sentinel_guard();
    h.record_guard(passed, "sentinel-not-leaked", "LEAK_OR_EXIT_OR_NO_FINDING");

    // 6. --all targets every tracked *.md while default stays scoped.
    let passed = h.all_guard();
    h.record_guard(passed, "all-targets-tracked", "ALL_SCOPE");

    // 7. git itself fails -> fail-closed.
    h.diff_files = String::from(BAD_FILE);
    h.check_case("git-failure-fails-closed", 1, "ok", "fail", &[]);

    // 8. Empty findings: npx writes only stderr and exits 1 -> fail-closed.
    h.reset_overrides();
    h.diff_files = String::from(BAD_FILE);
    h.check_case("empty-findings-fails-closed", 1, "fail", "diff", &[]);

    // 9. PATH without npx fails closed directly.
    h.reset_overrides();
    h.path_override = Some(h.bin_no_npx.clone());
    h.diff_files = String::from(BAD_FILE);
    h.check_case("npx-missing-from-path-fails-closed", 1, "ok", "diff", &[]);
    h.path_override = None;

    // 10. MD_LINT_BASE is forwarded to the git diff invocation.
    h.reset_overrides();
    h.md_lint_base = String::from("refs/heads/base-X");
    h.stub_valid_base = String::from("refs/heads/base-X");
    h.diff_files = String::from(OK_FILE);
    h.truncate_logs();
    let result = h.invoke("ok", "diff", &[]);
    let base_code = result.code;
    let git = h.git_log_bytes();
    let passed = base_code == 0 && has_diff_before(&git, b"refs/heads/base-X");
    h.record_guard(
        passed,
        "md-lint-base-forwarded",
        &format!("BASE_NOT_FORWARDED exit={base_code}"),
    );
    h.reset_overrides();

    // 11. An invalid base fails the git rev-parse --verify stub and exits 1.
    h.md_lint_base = String::from("no-such-base-ref");
    h.diff_files = String::from(BAD_FILE);
    h.check_case("invalid-base-fails-closed", 1, "ok", "diff", &[]);
    h.reset_overrides();

    // 12. MD_LINT_MODE=staged calls git diff --cached and ls-files --others.
    h.md_lint_mode = String::from("staged");
    h.stub_untracked_files = String::from(UNTRACKED_FILE);
    h.diff_files = String::from(STAGED_FILE);
    h.truncate_logs();
    let result = h.invoke("ok", "diff", &[]);
    let staged_code = result.code;
    let git = h.git_log_bytes();
    let npx = h.npx_log_bytes();
    let passed = staged_code == 0
        && contains_bytes(&git, b"--cached")
        && contains_bytes(&git, b"--others")
        && contains_bytes(&git, b"--exclude-standard")
        && contains_bytes(&npx, UNTRACKED_FILE.as_bytes());
    h.record_guard(
        passed,
        "staged-mode-scope",
        &format!("STAGED_SCOPE exit={staged_code}"),
    );
    h.reset_overrides();

    // 13. MARKDOWNLINT_VERSION is reflected in the npx invocation.
    h.markdownlint_version = String::from("9.9.9");
    h.diff_files = String::from(OK_FILE);
    h.truncate_logs();
    let result = h.invoke("ok", "diff", &[]);
    let version_code = result.code;
    let npx = h.npx_log_bytes();
    let passed =
        version_code == 0 && contains_bytes(&npx, b"markdownlint-cli@9.9.9");
    h.record_guard(
        passed,
        "markdownlint-version-forwarded",
        &format!("VERSION_NOT_FORWARDED exit={version_code}"),
    );
    h.reset_overrides();

    // 14. Git listings carry -c core.quotepath=false and -z in both modes.
    h.diff_files = String::from(OK_FILE);
    h.truncate_logs();
    let result = h.invoke("ok", "diff", &[]);
    let mut quote_code = result.code;
    h.md_lint_mode = String::from("staged");
    h.stub_untracked_files = String::from(UNTRACKED_FILE);
    h.diff_files = String::from(STAGED_FILE);
    let result = h.invoke("ok", "diff", &[]);
    if result.code != 0 {
        quote_code = result.code;
    }
    h.reset_overrides();
    let git = h.git_log_bytes();
    let passed = quote_code == 0
        && contains_bytes(&git, b"core.quotepath=false")
        && has_z_token(&git);
    h.record_guard(
        passed,
        "quotepath-nul-flags",
        &format!("FLAGS_MISSING exit={quote_code}"),
    );

    // 15. CLI --staged flag selects the staged scope.
    h.reset_overrides();
    h.stub_untracked_files = String::from(UNTRACKED_FILE);
    h.diff_files = String::from(STAGED_FILE);
    h.truncate_logs();
    let result = h.invoke("ok", "diff", &["--staged"]);
    let cli_staged_code = result.code;
    let git = h.git_log_bytes();
    let passed = cli_staged_code == 0
        && contains_bytes(&git, b"--cached")
        && contains_bytes(&git, b"--others");
    h.record_guard(
        passed,
        "cli-staged-flag",
        &format!("CLI_STAGED exit={cli_staged_code}"),
    );
    h.reset_overrides();

    // 16. --all combined with --staged is a usage error.
    h.diff_files = String::from(BAD_FILE);
    h.check_case(
        "all-staged-mutually-exclusive",
        1,
        "ok",
        "diff",
        &["--all", "--staged"],
    );

    // 17. Unknown CLI argument fails closed.
    h.check_case("invalid-arg-fails-closed", 1, "ok", "diff", &["--bogus"]);

    // 18. Invalid MD_LINT_MODE fails closed.
    h.md_lint_mode = String::from("bogus");
    h.check_case("invalid-mode-fails-closed", 1, "ok", "diff", &[]);
    h.reset_overrides();

    // 19. Probe failure dies before issuing the real lint call.
    h.diff_files = String::from(OK_FILE);
    h.check_case("probe-failure-fails-closed", 1, "failprobe", "diff", &[]);
    let npx = h.npx_log_bytes();
    let passed = count_call_lines(&npx) == 1;
    h.record_guard(passed, "probe-failure-no-lint-call", "PROBE_SCOPE");

    // 20. multi: duplicate findings collapse and no sentinel leaks.
    let passed = h.multi_guard();
    h.record_guard(passed, "multi-findings-deduped-no-leak", "MULTI_CONTRACT");

    // 21. Both probe and real lint carry markdownlint-cli@<version>.
    h.markdownlint_version = String::from("9.9.9");
    h.diff_files = String::from(OK_FILE);
    h.truncate_logs();
    let result = h.invoke("ok", "diff", &[]);
    let both_code = result.code;
    let npx = h.npx_log_bytes();
    let passed = both_code == 0
        && count_lines_containing(&npx, b"markdownlint-cli@9.9.9") >= 2;
    h.record_guard(
        passed,
        "cli-spec-on-probe-and-lint",
        &format!("SPEC_NOT_SHARED exit={both_code}"),
    );
    h.reset_overrides();

    // 22. Default pin is markdownlint-cli@0.50.1, never markdownlint@...
    h.diff_files = String::from(OK_FILE);
    h.truncate_logs();
    let result = h.invoke("ok", "diff", &[]);
    let def_code = result.code;
    let npx = h.npx_log_bytes();
    let passed = def_code == 0
        && count_lines_containing(&npx, b"markdownlint-cli@0.50.1") >= 2
        && !contains_bytes(&npx, b"markdownlint@0.50.1");
    h.record_guard(
        passed,
        "default-cli-spec",
        &format!("DEFAULT_SPEC exit={def_code}"),
    );

    // 23. Probe version differing from the pin fails closed.
    h.stub_probe_version = String::from("1.2.3");
    h.diff_files = String::from(OK_FILE);
    h.check_case("probe-version-mismatch-fails-closed", 1, "ok", "diff", &[]);

    // 24. Unparseable probe version fails closed.
    h.stub_probe_version = String::from("not-a-version");
    h.diff_files = String::from(OK_FILE);
    h.check_case("probe-version-unparseable-fails-closed", 1, "ok", "diff", &[]);
    h.reset_overrides();

    // 25. A newline inside a filename stays one argument.
    h.stub_nul_diff_file = String::from(NEWLINE_FILE);
    h.diff_files.clear();
    h.truncate_logs();
    let result = h.invoke("ok", "diff", &[]);
    let nl_code = result.code;
    let npx = h.npx_log_bytes();
    let passed = nl_code == 0 && contains_bytes(&npx, b"docs/line\\nbreak.md");
    h.record_guard(
        passed,
        "newline-path-single-arg",
        &format!("NEWLINE_ARG exit={nl_code}"),
    );
    h.reset_overrides();

    // 26. A listed but absent file is skipped; existing file still linted.
    h.diff_files = format!("{MISSING_FILE}\n{OK_FILE}");
    h.truncate_logs();
    let result = h.invoke("ok", "diff", &[]);
    let miss_code = result.code;
    let npx = h.npx_log_bytes();
    let passed = miss_code == 0
        && !contains_bytes(&npx, MISSING_FILE.as_bytes())
        && contains_bytes(&npx, OK_FILE.as_bytes());
    h.record_guard(
        passed,
        "missing-file-skipped",
        &format!("MISSING_ARG exit={miss_code}"),
    );
    h.reset_overrides();

    // 27. staged mode expands git show :<path> into scratch and lints THAT blob.
    h.md_lint_mode = String::from("staged");
    h.stub_require_marker = String::from("STAGED_BLOB_MARKER");
    h.diff_files = String::from(STAGED_FILE);
    let passed = h.staged_blob_guard();
    h.record_guard(passed, "staged-blob-expanded-and-mapped", "STAGED_BLOB");
    h.reset_overrides();

    // 28. Failed git show :<path> fails closed without calling npx.
    h.md_lint_mode = String::from("staged");
    h.stub_show_mode = String::from("fail");
    h.diff_files = String::from(STAGED_FILE);
    h.check_case("staged-expand-failure-fails-closed", 1, "ok", "diff", &[]);
    let passed = h.npx_log_bytes().is_empty();
    h.record_guard(
        passed,
        "staged-expand-failure-no-lint-call",
        "NPX_CALL",
    );
    h.reset_overrides();

    println!("result: ok={} fail={}", h.ok, h.fail);
    Some(h.fail)
}

fn main() -> ExitCode {
    let repo = resolve_repo_root();
    let gate = repo.join("ci").join("scripts").join("lint-md.rs");
    if !gate.is_file() {
        println!("FAIL: GATE_MISSING");
        return ExitCode::from(1);
    }
    let tmp = match TempDir::new("test-lint-md") {
        Some(dir) => dir,
        None => {
            println!("FAIL: TMP_UNAVAILABLE");
            return ExitCode::from(1);
        }
    };
    let target_bin = match resolve_target_bin(&tmp, &gate) {
        Some(bin) => bin,
        None => {
            println!("FAIL: COMPILE_FAILED");
            return ExitCode::from(1);
        }
    };
    let fail = match run_tests(&tmp, target_bin) {
        Some(fail) => fail,
        None => {
            println!("FAIL: SETUP_FAILED");
            1
        }
    };
    if fail == 0 {
        ExitCode::from(0)
    } else {
        ExitCode::from(1)
    }
}
