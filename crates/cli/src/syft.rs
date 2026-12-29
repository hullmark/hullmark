//! Running Syft (<https://github.com/anchore/syft>) to generate an SBOM.
//!
//! Syft is used only if it is already installed: it is looked up in the
//! absolute directories of `PATH` and run directly, without a shell, with
//! an argument array and a timeout. Only the directory the user passed is
//! given to it; nothing from an SBOM is ever passed to Syft.
//!
//! Syft reads `.syft.yaml` and `.syft/config.yaml` from its current
//! directory. The directory being scanned is usually an untrusted
//! repository, and such a file could make Syft write its log over any
//! file, skip packages or use the network. So Syft runs in a new, empty
//! directory that only the user can access (see [`PrivateDir`]), and the
//! scanned directory is passed as an absolute path. The directory of the
//! `syft` executable is not used: it may itself lie inside the scanned
//! project (`./bin/syft` in CI), and comparing paths reliably across
//! symbolic links and case-insensitive file systems is harder than not
//! depending on it. The user's own configuration (`~/.syft.yaml`, the XDG
//! locations) and `SYFT_*` variables still apply.

use std::ffi::{OsStr, OsString};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use hullmark_core::escape_for_terminal;
use hullmark_core::file::random;
use hullmark_core::sbom::{Limits, Sbom, Warning};

use crate::error::CliError;

/// How long Syft may run before it is stopped.
pub const TIMEOUT: Duration = Duration::from_secs(600);

/// Shortens [`TIMEOUT`] (in milliseconds) for the command-line tests, which
/// run a fake `syft` that never exits. Values above [`TIMEOUT`] are ignored.
const TEST_TIMEOUT_ENV: &str = "HULLMARK_TEST_SYFT_TIMEOUT_MS";

/// Lines of Syft's standard error shown when it fails.
const STDERR_LINES: usize = 20;
/// Characters shown per line of Syft's standard error.
const STDERR_LINE_CHARS: usize = 200;
/// Bytes of the end of Syft's standard error kept in memory.
const STDERR_KEEP: usize = 32 * 1024;

/// The timeout to use: [`TIMEOUT`], or a shorter one set for tests.
pub fn timeout() -> Duration {
    std::env::var(TEST_TIMEOUT_ENV)
        .ok()
        .and_then(|ms| ms.parse().ok())
        .map(Duration::from_millis)
        .map_or(TIMEOUT, |t| t.min(TIMEOUT))
}

/// Always set (names from `syft config`, Syft 1.57): no update check, and
/// no features that are on by default and run programs from the scanned
/// project's toolchain or clone repositories. `golang.use-packages-lib`
/// runs `go list` in the project, which may download modules.
pub const ALWAYS_ENV: [(&str, &str); 3] = [
    ("SYFT_CHECK_FOR_APP_UPDATE", "false"),
    ("SYFT_GOLANG_USE_PACKAGES_LIB", "false"),
    ("SYFT_CPP_VCPKG_ALLOW_GIT_CLONE", "false"),
];

/// Syft settings that use the network, turned off with `--offline`. They
/// are off by default but can be turned on by the user's configuration.
/// An empty `SYFT_ENRICH` overrides `enrich` from a configuration file.
pub const OFFLINE_ENV: [(&str, &str); 6] = [
    ("SYFT_ENRICH", ""),
    ("SYFT_GOLANG_SEARCH_REMOTE_LICENSES", "false"),
    ("SYFT_JAVA_USE_NETWORK", "false"),
    ("SYFT_JAVA_RESOLVE_TRANSITIVE_DEPENDENCIES", "false"),
    ("SYFT_JAVASCRIPT_SEARCH_REMOTE_LICENSES", "false"),
    ("SYFT_PYTHON_SEARCH_REMOTE_LICENSES", "false"),
];

/// A new, empty directory under the system temporary directory, readable
/// only by the user on Unix, removed when dropped.
struct PrivateDir(PathBuf);

impl PrivateDir {
    /// Creates `hullmark-syft-<pid>-<random>`; creation fails rather than
    /// reusing anything that already exists, so another user cannot
    /// prepare the directory. The random part (the clock and a randomly
    /// keyed hash) makes the name hard to guess in advance.
    fn new() -> io::Result<Self> {
        let base = std::env::temp_dir();
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        let mut last = io::Error::from(io::ErrorKind::AlreadyExists);
        for n in 0..100 {
            let dir = base.join(format!(
                "hullmark-syft-{}-{:016x}",
                std::process::id(),
                random(n)
            ));
            match builder.create(&dir) {
                Ok(()) => return Ok(Self(dir)),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => last = e,
                Err(e) => return Err(e),
            }
        }
        Err(last)
    }
}

impl Drop for PrivateDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Finds `syft` (`syft.exe` on Windows) in the absolute directories listed
/// in `PATH`. Relative and empty entries (an empty entry means the current
/// directory) are skipped; an absolute entry that points into the project,
/// such as `node_modules/.bin`, is still searched. On Unix, files without
/// an execute bit are skipped.
pub fn find() -> Option<PathBuf> {
    let name = format!("syft{}", std::env::consts::EXE_SUFFIX);
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .filter(|dir| dir.is_absolute())
        .map(|dir| dir.join(&name))
        .find(|candidate| is_executable(candidate))
}

#[cfg(unix)]
fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

#[cfg(not(unix))]
fn is_executable(path: &Path) -> bool {
    path.is_file()
}

/// The arguments for scanning `dir`, which must be absolute:
/// `scan dir:<dir> -o cyclonedx-json --source-name <name>`, with the name
/// from [`source_name`], so that the SBOM does not contain the absolute
/// path.
fn args(dir: &Path) -> Vec<OsString> {
    let mut target = OsString::from("dir:");
    target.push(dir);
    vec![
        "scan".into(),
        target,
        "-o".into(),
        "cyclonedx-json".into(),
        "--source-name".into(),
        source_name(dir).into(),
    ]
}

/// The last component of `dir`, or `project` if there is none or it is
/// not plain text: not UTF-8, blank, with characters that
/// [`escape_for_terminal`] changes (control and invisible characters,
/// `##[`), or with `::`. The name ends up in the SBOM and in reports.
fn source_name(dir: &Path) -> &str {
    dir.file_name()
        .and_then(OsStr::to_str)
        .filter(|name| {
            !name.trim().is_empty() && !name.contains("::") && escape_for_terminal(name) == *name
        })
        .unwrap_or("project")
}

/// Runs Syft on `dir` (see [`args`]) and returns its standard output, at
/// most `max_bytes` long, with [`ALWAYS_ENV`] and, with `offline`,
/// [`OFFLINE_ENV`] set, in a [`PrivateDir`].
///
/// Errors: [`CliError::ToolFailed`] if Syft cannot be started, exits with
/// an error or runs longer than `timeout`; `SbomTooLarge` if it prints
/// more than `max_bytes`; [`CliError::NotADirectory`] if `dir` cannot be
/// made absolute.
pub fn scan(
    exe: &Path,
    dir: &Path,
    offline: bool,
    max_bytes: usize,
    timeout: Duration,
) -> Result<Vec<u8>, CliError> {
    let dir = std::path::absolute(dir).map_err(|_| CliError::NotADirectory(dir.to_path_buf()))?;
    // Kept until this function returns, also on errors and timeouts.
    let workdir = PrivateDir::new().map_err(CliError::ToolWorkdir)?;
    let mut command = Command::new(exe);
    command
        .args(args(&dir))
        .current_dir(&workdir.0)
        .envs(ALWAYS_ENV);
    if offline {
        command.envs(OFFLINE_ENV);
    }
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| failed(format!("cannot run {}: {e}", exe.display()), Vec::new()))?;
    let (Some(stdout), Some(stderr)) = (child.stdout.take(), child.stderr.take()) else {
        stop(&mut child);
        return Err(failed(
            "cannot read the output of syft".to_owned(),
            Vec::new(),
        ));
    };
    let mut out_reader = Some(thread::spawn(move || {
        let mut bytes = Vec::new();
        let result = stdout
            .take(
                u64::try_from(max_bytes)
                    .unwrap_or(u64::MAX)
                    .saturating_add(1),
            )
            .read_to_end(&mut bytes);
        result.map(|_| bytes)
    }));
    let err_reader = thread::spawn(move || read_tail(stderr));
    let deadline = Instant::now() + timeout;
    let mut output = None;
    loop {
        if let Some(reader) = out_reader.take_if(|r| r.is_finished()) {
            let bytes = join(reader)?
                .map_err(|e| failed(format!("cannot read the output of syft: {e}"), Vec::new()))?;
            if bytes.len() > max_bytes {
                stop(&mut child);
                return Err(CliError::Core(hullmark_core::Error::SbomTooLarge {
                    what: "bytes",
                    limit: max_bytes,
                }));
            }
            output = Some(bytes);
        }
        let status = child
            .try_wait()
            .map_err(|e| failed(format!("cannot wait for syft: {e}"), Vec::new()))?;
        if let (Some(status), Some(_)) = (status, &output)
            && err_reader.is_finished()
        {
            let lines = stderr_lines(&join(err_reader)?);
            return match (status.success(), output) {
                (true, Some(bytes)) => Ok(bytes),
                _ => {
                    let how = status.code().map_or_else(
                        || "was stopped by a signal".to_owned(),
                        |c| format!("exited with code {c}"),
                    );
                    Err(failed(format!("syft {how}"), lines))
                }
            };
        }
        if Instant::now() >= deadline {
            stop(&mut child);
            // The reader threads are left behind: a process started by
            // syft may still hold the pipes open.
            return Err(failed(
                format!(
                    "syft did not finish within {} and was stopped",
                    describe(timeout)
                ),
                Vec::new(),
            ));
        }
        thread::sleep(Duration::from_millis(20));
    }
}

/// Reads the SBOM that [`scan`] returned. If it cannot be read, the error
/// says that it came from Syft, not from a file of the user; an exceeded
/// limit is reported as for a file.
pub fn read(bytes: &[u8], limits: &Limits) -> Result<(Sbom, Vec<Warning>), CliError> {
    Sbom::from_json_bytes_with_limits(bytes, limits).map_err(|err| match err {
        hullmark_core::Error::SbomTooLarge { .. } => CliError::Core(err),
        _ => CliError::ToolOutput(err),
    })
}

/// `10 minutes`, `2 seconds` (rounded up) or `500 ms`.
fn describe(timeout: Duration) -> String {
    let ms = timeout.as_millis();
    match ms {
        0..1000 => format!("{ms} ms"),
        _ if ms.is_multiple_of(60_000) => format!("{} minutes", ms / 60_000),
        _ => format!("{} seconds", ms.div_ceil(1000)),
    }
}

fn failed(message: String, stderr: Vec<String>) -> CliError {
    CliError::ToolFailed { message, stderr }
}

fn stop(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

fn join<T>(handle: JoinHandle<T>) -> Result<T, CliError> {
    handle
        .join()
        .map_err(|_| failed("reading the output of syft failed".to_owned(), Vec::new()))
}

/// Reads a stream to the end and keeps about the last [`STDERR_KEEP`] bytes.
fn read_tail(mut stream: impl Read) -> Vec<u8> {
    let mut kept = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => kept.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
        if kept.len() > 2 * STDERR_KEEP {
            kept.drain(..kept.len() - STDERR_KEEP);
        }
    }
    kept
}

/// The last [`STDERR_LINES`] non-empty lines, without ANSI colour codes and
/// shortened. Not escaped yet: [`CliError::report`] escapes them.
fn stderr_lines(bytes: &[u8]) -> Vec<String> {
    let text = String::from_utf8_lossy(bytes);
    let lines: Vec<String> = text
        .lines()
        .map(|line| {
            strip_ansi(line)
                .chars()
                .take(STDERR_LINE_CHARS)
                .collect::<String>()
        })
        .filter(|line| !line.trim().is_empty())
        .collect();
    lines[lines.len().saturating_sub(STDERR_LINES)..].to_vec()
}

/// Removes ANSI CSI sequences (`ESC [ ... final byte`), which syft uses for
/// colour. Any other control character is escaped later.
fn strip_ansi(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' && chars.peek() == Some(&'[') {
            chars.next();
            for c in chars.by_ref() {
                if ('\u{40}'..='\u{7e}').contains(&c) {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arguments_use_an_absolute_target_and_a_source_name() {
        let dir = std::path::absolute("my-app").unwrap();
        let args = args(&dir);
        assert_eq!(args[1], OsString::from(format!("dir:{}", dir.display())));
        assert_eq!(
            args[4..],
            [OsString::from("--source-name"), "my-app".into()]
        );
        let root = std::path::absolute("/").unwrap();
        assert_eq!(args_name(&root), "project");
    }

    #[test]
    fn unusual_source_names_are_replaced() {
        for name in [
            " ",
            "a\u{1b}b",
            "xx::y",
            "##[add-mask]s",
            "a\u{202e}b",
            "a\nb",
        ] {
            let dir = Path::new("/work").join(name);
            assert_eq!(source_name(&dir), "project", "{name:?}");
        }
        assert_eq!(source_name(Path::new("/work/my app-1.0")), "my app-1.0");
    }

    #[test]
    fn private_dirs_are_new_and_removed() {
        let a = PrivateDir::new().unwrap();
        let b = PrivateDir::new().unwrap();
        assert_ne!(a.0, b.0);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&a.0).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o700);
        }
        let path = a.0.clone();
        drop(a);
        assert!(!path.exists());
    }

    fn args_name(dir: &Path) -> OsString {
        args(dir).swap_remove(5)
    }

    #[test]
    fn timeouts_are_described() {
        assert_eq!(describe(Duration::ZERO), "0 ms");
        assert_eq!(describe(Duration::from_millis(1500)), "2 seconds");
        assert_eq!(describe(TIMEOUT), "10 minutes");
    }

    #[test]
    fn ansi_colour_is_removed_other_escapes_stay() {
        assert_eq!(strip_ansi("\u{1b}[31mbad\u{1b}[0m"), "bad");
        assert_eq!(strip_ansi("a\u{1b}]8;;x\u{7}b"), "a\u{1b}]8;;x\u{7}b");
    }

    #[test]
    fn stderr_keeps_the_last_lines() {
        let text: String = (0..30).map(|i| format!("line {i}\n\n")).collect();
        let lines = stderr_lines(text.as_bytes());
        assert_eq!(lines.len(), STDERR_LINES);
        assert_eq!(lines[0], "line 10");
        assert_eq!(stderr_lines(&[b'x'; 1000])[0].len(), STDERR_LINE_CHARS);
    }

    #[test]
    fn tail_is_bounded() {
        let data = vec![b'a'; 10 * STDERR_KEEP];
        assert!(read_tail(data.as_slice()).len() <= 2 * STDERR_KEEP);
    }
}
