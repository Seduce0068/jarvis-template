#![forbid(unsafe_code)]
// Shell static analysis for all tracked *.sh files (P2-5).
// Pure-Rust port of check-shell.sh: bash -n and shellcheck are mandatory
// gates, while shfmt drift is reported as a warning only.

use std::env;
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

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
        Ok(meta) if meta.is_file() => meta.permissions().mode() & 0o111 != 0,
        _ => false,
    }
}

fn find_executable(name: &str) -> Option<PathBuf> {
    if name.contains('/') {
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

struct TempFile {
    path: PathBuf,
    file: File,
}

impl TempFile {
    fn create(prefix: &str) -> io::Result<Self> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let base = env::temp_dir();
        for _ in 0..256 {
            let id = NEXT.fetch_add(1, Ordering::Relaxed);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0);
            let path = base.join(format!(
                "{prefix}-{}-{nanos}-{id}",
                std::process::id()
            ));
            match OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)
            {
                Ok(file) => return Ok(TempFile { path, file }),
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(err),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "temporary file name collision",
        ))
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn write_head_lines<W: Write>(writer: &mut W, data: &[u8], max_lines: usize) {
    let mut end = data.len();
    let mut seen = 0usize;
    for (index, &byte) in data.iter().enumerate() {
        if byte == b'\n' {
            seen += 1;
            if seen == max_lines {
                end = index + 1;
                break;
            }
        }
    }
    if end > 0 {
        let _ = writer.write_all(&data[..end]);
    }
}

fn main() -> ExitCode {
    let repo = repo_root();
    let capture = match TempFile::create("check-shell-sc") {
        Ok(file) => file,
        Err(_) => {
            eprintln!("FAIL: mktemp -d failed");
            return ExitCode::from(1);
        }
    };

    let git_output = Command::new("git")
        .current_dir(&repo)
        .args(["ls-files", "-z", "*.sh"])
        .output();
    let git_output = match git_output {
        Ok(output) if output.status.success() => output,
        _ => {
            eprintln!("FAIL: git ls-files '*.sh' failed");
            return ExitCode::from(1);
        }
    };
    let scripts: Vec<OsString> = git_output
        .stdout
        .split(|&byte| byte == 0)
        .filter(|part| !part.is_empty())
        .map(|part| OsString::from_vec(part.to_vec()))
        .collect();
    if scripts.is_empty() {
        eprintln!("FAIL: no tracked *.sh files to check");
        return ExitCode::from(1);
    }

    let mut ok = 0usize;
    let mut fail = 0usize;
    for script in &scripts {
        let path = Path::new(script);
        let result = Command::new("bash")
            .current_dir(&repo)
            .arg("-n")
            .arg(path)
            .output();
        let failed = match &result {
            Ok(output) => !output.status.success(),
            Err(_) => true,
        };
        if failed {
            println!("FAIL bash -n: {}", path.display());
            let _ = io::stdout().flush();
            let stderr_bytes: Vec<u8> = match result {
                Ok(output) => output.stderr,
                Err(err) => format!("{err}\n").into_bytes(),
            };
            let mut err_stream = io::stderr().lock();
            write_head_lines(&mut err_stream, &stderr_bytes, 3);
            let _ = err_stream.flush();
            fail += 1;
        } else {
            ok += 1;
        }
    }

    if find_executable("shellcheck").is_none() {
        eprintln!("FAIL: shellcheck is not installed (required gate; install it in the CI runner / environment)");
        fail += 1;
    } else {
        let stdout_handle = match capture.file.try_clone() {
            Ok(file) => file,
            Err(_) => {
                eprintln!("FAIL: mktemp -d failed");
                return ExitCode::from(1);
            }
        };
        let stderr_handle = match capture.file.try_clone() {
            Ok(file) => file,
            Err(_) => {
                eprintln!("FAIL: mktemp -d failed");
                return ExitCode::from(1);
            }
        };
        let status = Command::new("shellcheck")
            .current_dir(&repo)
            .args(scripts.iter())
            .stdout(Stdio::from(stdout_handle))
            .stderr(Stdio::from(stderr_handle))
            .status();
        let passed = matches!(&status, Ok(status) if status.success());
        let combined = fs::read(&capture.path).unwrap_or_default();
        if passed {
            println!("shellcheck: OK");
        } else {
            println!("FAIL: shellcheck found issues");
            let _ = io::stdout().flush();
            let mut err_stream = io::stderr().lock();
            write_head_lines(&mut err_stream, &combined, 20);
            let _ = err_stream.flush();
            fail += 1;
        }
    }

    if find_executable("shfmt").is_some() {
        let mut count = 0usize;
        for script in &scripts {
            let path = Path::new(script);
            if let Ok(output) = Command::new("shfmt")
                .current_dir(&repo)
                .arg("-d")
                .arg(path)
                .stderr(Stdio::null())
                .output()
            {
                if !output.stdout.is_empty() {
                    count += 1;
                }
            }
        }
        if count > 0 {
            println!("shfmt: WARN ({count} scripts differ; formatting not enforced)");
        } else {
            println!("shfmt: OK");
        }
    }

    println!("== shell check: ok={ok} fail={fail} ==");
    if fail == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}
