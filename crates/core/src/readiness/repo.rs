//! Running the automatic checks of a rule against files in a repository.

use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use super::sbom::{self, MAX_CHECKED_SBOM_SIZE, UnreadFormat};
use crate::error::{Error, Result};
use crate::file::{ReadError, read_limited_verified};
use crate::policy::PLACEHOLDER;
use crate::rules::Check;
use crate::security_txt;

/// Largest file a check reads, in bytes (1 MiB). SBOMs of an `sbom` check
/// have their own limit, [`MAX_CHECKED_SBOM_SIZE`].
pub const MAX_CHECKED_FILE_SIZE: u64 = 1024 * 1024;

/// How many problems of one file a [`CheckResult`] lists.
const MAX_PROBLEMS: usize = 10;

/// A repository directory whose files checks may read.
#[derive(Debug, Clone)]
pub struct Repo {
    /// The directory with symbolic links resolved.
    root: PathBuf,
}

/// The result of running one [`Check`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CheckResult {
    /// The first path that passed, as written in the rule; `None` if the
    /// check failed.
    pub passed: Option<String>,
    /// If the check failed, the problems of files that were found but do not
    /// count, in the order of the rule's paths: at most the first 10 of each
    /// file, then [`ProblemKind::More`]. Empty with `passed == None`: none of
    /// the files exists. An `sbom` check gives only the problem of the file
    /// that is closest to counting.
    pub problems: Vec<FileProblem>,
    /// Problems of the files tried before the one that passed (as many as in
    /// `problems`), except that the text is missing, then remarks on the file that passed, such as an
    /// `Expires` date more than a year ahead in `security.txt`. An `sbom`
    /// check gives none.
    pub warnings: Vec<FileProblem>,
    /// The format of the file that passed, if an `sbom` check accepted it
    /// without checking its content because the format is not read.
    pub unchecked: Option<UnreadFormat>,
}

/// Why a file does not count for a check, or a warning about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileProblem {
    /// The path as written in the rule (relative, `/`-separated).
    pub path: String,
    /// What is wrong.
    pub kind: ProblemKind,
}

/// The kinds of [`FileProblem`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProblemKind {
    /// The file still contains the placeholder `[REPLACE:` from
    /// `hullmark init`: a draft that is not filled in.
    Placeholder,
    /// The file does not contain the text the check looks for.
    TextMissing,
    /// A `security.txt` file has a format problem.
    SecurityTxt(security_txt::Problem),
    /// The path, or a symbolic link on it, leads outside the repository.
    OutsideRepository,
    /// The system did not say where the opened file lies, so it may be
    /// outside the repository. On Linux this needs `/proc`.
    LocationUnknown,
    /// A symbolic link on the path points to nothing.
    BrokenLink,
    /// A directory, FIFO, device or socket, not a regular file.
    NotRegular,
    /// Larger than the limit, given in bytes: [`MAX_CHECKED_FILE_SIZE`], or
    /// [`MAX_CHECKED_SBOM_SIZE`] for an `sbom` check.
    TooLarge(u64),
    /// A file with no content, or only whitespace.
    Empty,
    /// An SBOM that cannot be read; the reader's message, already escaped
    /// and shortened.
    SbomUnusable(String),
    /// An SBOM that exceeds a limit of the reader other than its size; the
    /// reader's message.
    SbomLimit(String),
    /// A file that starts with a UTF-16 byte order mark; only UTF-8 is read.
    Utf16,
    /// XML that is not a CycloneDX SBOM, such as a Maven `bom.xml`.
    OtherXml,
    /// An SBOM that lists no components, or only the product itself, local Dart
    /// packages and GitHub Actions.
    NoComponents,
    /// A `security.txt` file that is not UTF-8.
    NotUtf8,
    /// The path in the rule is not a plain relative path (only possible
    /// for a [`Check`] that did not come from a validated rule).
    InvalidPath,
    /// The file could not be read; the I/O error kind.
    Unreadable(ErrorKind),
    /// The file has this many more problems, which are not listed.
    More(usize),
}

impl Repo {
    /// Opens the repository at `dir`, resolving symbolic links.
    ///
    /// # Errors
    /// [`Error::RepoDir`] if `dir` does not exist or is not a directory;
    /// [`Error::Io`] if it cannot be resolved for another reason.
    pub fn open(dir: &Path) -> Result<Self> {
        let not_dir = |reason| Error::RepoDir {
            path: dir.to_path_buf(),
            reason,
        };
        let root = std::fs::canonicalize(dir).map_err(|source| match source.kind() {
            ErrorKind::NotFound => not_dir("the directory does not exist"),
            _ => Error::Io {
                path: dir.to_path_buf(),
                source,
            },
        })?;
        if !root.is_dir() {
            return Err(not_dir("not a directory"));
        }
        Ok(Self { root })
    }

    /// Runs `check`: tries its paths in order and stops at the first file
    /// that passes. `now` is used for the `Expires` date of `security.txt`.
    ///
    /// A file counts only if it is a regular file of at most
    /// [`MAX_CHECKED_FILE_SIZE`] inside the repository (symbolic links are
    /// followed only while they stay inside), is not in UTF-16 (by its byte
    /// order mark), is not empty or blank, does not contain the placeholder
    /// `[REPLACE:`, contains the text of a
    /// `file_contains` check (with its `ignore_case` option; with `heading`,
    /// at the start of a Markdown heading outside code blocks and HTML
    /// comments), and, if it is named `security.txt`, passes
    /// [`security_txt::validate`]; `Expires` more than a year ahead and an
    /// OpenPGP signature, which is not verified, are only warnings. Problems
    /// are returned in the result, not as errors.
    ///
    /// For an `sbom` check, the file may have up to [`MAX_CHECKED_SBOM_SIZE`]
    /// bytes and only has to be an SBOM that
    /// [`crate::sbom::Sbom::from_json_bytes`] reads and that lists a
    /// component besides the product and GitHub Actions. A file in an [`UnreadFormat`] passes
    /// with [`CheckResult::unchecked`] if no other file passes.
    pub fn run(&self, check: &Check, now: SystemTime) -> CheckResult {
        let (paths, needle) = match check {
            Check::Sbom { paths } => return self.run_sbom(paths),
            Check::FileExists { paths } => (paths, None),
            Check::FileContains {
                paths,
                text,
                ignore_case,
                heading,
            } => (
                paths,
                Some(Needle {
                    text: text.as_bytes(),
                    ignore_case: *ignore_case,
                    heading: *heading,
                }),
            ),
        };
        let mut result = CheckResult::default();
        for path in paths {
            let problem = |kind| FileProblem {
                path: path.clone(),
                kind,
            };
            let bytes = match self.read(path, MAX_CHECKED_FILE_SIZE) {
                Ok(Some(bytes)) => bytes,
                Ok(None) => continue,
                Err(kind) => {
                    result.problems.push(problem(kind));
                    continue;
                }
            };
            let (errors, warnings) = examine(path, &bytes, needle.as_ref(), now);
            if errors.is_empty() {
                // The text may be in any of the files, but what else is
                // wrong with the earlier ones would go unnoticed.
                let mut remarks = result.problems;
                remarks.retain(|p| p.kind != ProblemKind::TextMissing);
                remarks.extend(warnings.into_iter().map(problem));
                return CheckResult {
                    passed: Some(path.clone()),
                    warnings: remarks,
                    ..CheckResult::default()
                };
            }
            result.problems.extend(errors.into_iter().map(problem));
        }
        result
    }

    fn run_sbom(&self, paths: &[String]) -> CheckResult {
        let mut unchecked = None;
        let mut problems = Vec::new();
        for path in paths {
            let outcome = match self.read(path, MAX_CHECKED_SBOM_SIZE) {
                Ok(Some(bytes)) => sbom::examine(&bytes),
                Ok(None) => continue,
                Err(kind) => Err(kind),
            };
            match outcome {
                Ok(None) => {
                    return CheckResult {
                        passed: Some(path.clone()),
                        ..CheckResult::default()
                    };
                }
                Ok(Some(format)) => {
                    unchecked.get_or_insert((path, format));
                }
                Err(kind) => problems.push(FileProblem {
                    path: path.clone(),
                    kind,
                }),
            }
        }
        if let Some((path, format)) = unchecked {
            return CheckResult {
                passed: Some(path.clone()),
                unchecked: Some(format),
                ..CheckResult::default()
            };
        }
        let closest = problems.into_iter().min_by_key(|p| sbom::distance(&p.kind));
        CheckResult {
            problems: closest.into_iter().collect(),
            ..CheckResult::default()
        }
    }

    /// Reads a file of the repository of at most `max` bytes; `Ok(None)` if
    /// it does not exist.
    fn read(&self, path: &str, max: u64) -> Result<Option<Vec<u8>>, ProblemKind> {
        let plain = path.split('/').all(|part| {
            !part.is_empty()
                && part != "."
                && part != ".."
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        });
        if !plain {
            return Err(ProblemKind::InvalidPath);
        }
        let joined = path
            .split('/')
            .fold(self.root.clone(), |p, part| p.join(part));
        match std::fs::symlink_metadata(&joined) {
            Ok(_) => {}
            Err(e) if missing(&e) => return Ok(None),
            Err(e) => return Err(ProblemKind::Unreadable(e.kind())),
        }
        let real = std::fs::canonicalize(&joined).map_err(|e| match e.kind() {
            ErrorKind::NotFound => ProblemKind::BrokenLink,
            kind => ProblemKind::Unreadable(kind),
        })?;
        if !real.starts_with(&self.root) {
            return Err(ProblemKind::OutsideRepository);
        }
        // `real` has no links left; a final link swapped in now is refused.
        // A directory on the path can still be swapped for a link between
        // the check and the open: on Linux the opened file's own path
        // (from /proc) must be known and inside the repository; elsewhere
        // the path is resolved again after reading, which is only best
        // effort.
        let refused = std::cell::Cell::new(None);
        let verify = |file: &std::fs::File| match opened_inside(file, &self.root) {
            Ok(()) => true,
            Err(problem) => {
                refused.set(Some(problem));
                false
            }
        };
        let read = read_limited_verified(&real, max, false, verify);
        if let Some(problem) = refused.take() {
            return Err(problem);
        }
        match read {
            Ok((bytes, _)) => match std::fs::canonicalize(&real) {
                Ok(again) if again == real && again.starts_with(&self.root) => Ok(Some(bytes)),
                Ok(_) => Err(ProblemKind::OutsideRepository),
                Err(e) => Err(ProblemKind::Unreadable(e.kind())),
            },
            Err(ReadError::NotFound) => Ok(None),
            Err(ReadError::NotRegular) => Err(ProblemKind::NotRegular),
            Err(ReadError::TooLarge) => Err(ProblemKind::TooLarge(max)),
            Err(ReadError::Symlink | ReadError::Changed) => {
                Err(ProblemKind::Unreadable(ErrorKind::Other))
            }
            Err(ReadError::Io(e)) => Err(ProblemKind::Unreadable(e.kind())),
        }
    }
}

/// Checks that the opened file lies inside `root`, by the path the kernel
/// has for the open file. If that path cannot be read (for example because
/// `/proc` is not mounted), the file is refused.
#[cfg(target_os = "linux")]
fn opened_inside(file: &std::fs::File, root: &Path) -> Result<(), ProblemKind> {
    use std::os::fd::AsRawFd;
    let link = format!("/proc/self/fd/{}", file.as_raw_fd());
    location_inside(std::fs::read_link(link), root)
}

#[cfg(target_os = "linux")]
fn location_inside(location: std::io::Result<PathBuf>, root: &Path) -> Result<(), ProblemKind> {
    match location {
        Ok(path) if path.starts_with(root) => Ok(()),
        Ok(_) => Err(ProblemKind::OutsideRepository),
        Err(_) => Err(ProblemKind::LocationUnknown),
    }
}

/// Other systems have no such path: the caller's checks of the path name
/// have to do.
#[cfg(not(target_os = "linux"))]
fn opened_inside(_file: &std::fs::File, _root: &Path) -> Result<(), ProblemKind> {
    Ok(())
}

/// Whether an error means that a path does not exist: a missing file or a
/// file where a directory was expected on the way.
fn missing(e: &std::io::Error) -> bool {
    matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory)
}

/// The text a `file_contains` check looks for, with its options.
struct Needle<'a> {
    text: &'a [u8],
    ignore_case: bool,
    heading: bool,
}

impl Needle<'_> {
    fn found_in(&self, bytes: &[u8]) -> bool {
        if !self.heading {
            return contains(bytes, self.text, self.ignore_case);
        }
        let bytes = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes);
        // The columns where the text of the open list items starts, and the
        // block that hides the lines we are in.
        let mut items: Vec<usize> = Vec::new();
        let mut hidden = None;
        for line in bytes.split(|&b| b == b'\n') {
            let indent = indentation(line, 0);
            let (mut column, mut line) = (indent, line.trim_ascii_start());
            // Text further to the left ends a list item and what is in it.
            while !line.is_empty() && items.last().is_some_and(|&at| column < at) {
                items.pop();
                hidden = None;
            }
            let mut item = items.last().copied().unwrap_or(0);
            match hidden {
                Some(Hidden::Comment) => {
                    if contains(line, b"-->", false) {
                        hidden = None;
                    }
                    continue;
                }
                Some(Hidden::Fence(mark, length)) => {
                    let (run, rest) = marks(line, mark);
                    if run >= length && column < item + 4 && rest.trim_ascii().is_empty() {
                        hidden = None;
                    }
                    continue;
                }
                None => {}
            }
            while column < item + 4
                && let Some(marker) = list_marker(line)
            {
                let end = column + marker;
                column = indentation(&line[marker..], end);
                line = line[marker..].trim_ascii_start();
                // An empty item, or one that starts with indented code.
                let far = line.is_empty() || column > end + 4;
                item = if far { end + 1 } else { column };
                items.push(item);
            }
            // An indented code block.
            if column >= item + 4 {
                continue;
            }
            // As in CommonMark, a comment hides the lines after it only if
            // it starts its line.
            if line.starts_with(b"<!--") {
                if !contains(line, b"-->", false) {
                    hidden = Some(Hidden::Comment);
                }
                continue;
            }
            let mark = line.first().copied().unwrap_or_default();
            let (run, rest) = marks(line, mark);
            // Backquotes later in the line: inline code, not a fence.
            if run >= 3 && (mark == b'~' || mark == b'`' && !rest.contains(&b'`')) {
                hidden = Some(Hidden::Fence(mark, run));
                continue;
            }
            // Headings next to a list marker or far to the right in a list do
            // not count.
            if mark != b'#'
                || run > 6
                || column != indent
                || indent >= 4
                || !matches!(rest.first(), Some(b' ' | b'\t'))
            {
                continue;
            }
            let title = without_number(rest.trim_ascii_start());
            let starts = title.get(..self.text.len()).is_some_and(|head| {
                if self.ignore_case {
                    head.eq_ignore_ascii_case(self.text)
                } else {
                    head == self.text
                }
            });
            if starts {
                return true;
            }
        }
        false
    }
}

/// What hides the lines of a Markdown text that look like headings.
enum Hidden {
    /// An HTML comment.
    Comment,
    /// A fenced code block, with the character and length of its fence.
    Fence(u8, usize),
}

/// How often `mark` is repeated at the start of a line, and what follows.
fn marks(line: &[u8], mark: u8) -> (usize, &[u8]) {
    let run = line.iter().take_while(|&&b| b == mark).count();
    (run, &line[run..])
}

/// The column after the spaces and tabs at the start of `text`, which itself
/// starts at `column`. Tab stops are every four columns.
fn indentation(text: &[u8], column: usize) -> usize {
    text.iter()
        .take_while(|b| matches!(b, b' ' | b'\t'))
        .fold(column, |at, &b| match b {
            b'\t' => (at / 4 + 1) * 4,
            _ => at + 1,
        })
}

/// The length of a list marker (`-`, `*`, `+`, `1.` or `1)`) at the start of
/// a line.
fn list_marker(line: &[u8]) -> Option<usize> {
    let digits = line.iter().take_while(|b| b.is_ascii_digit()).count();
    let marks: &[u8] = match digits {
        0 => b"-*+",
        1..=9 => b".)",
        _ => return None,
    };
    let after = line.get(digits + 1);
    (line.get(digits).is_some_and(|b| marks.contains(b))
        && after.is_none_or(u8::is_ascii_whitespace))
    .then_some(digits + 1)
}

/// Whether a file has no content besides whitespace and byte order marks.
fn is_blank(bytes: &[u8]) -> bool {
    String::from_utf8_lossy(bytes)
        .chars()
        .all(|c| c.is_whitespace() || c == '\u{feff}')
}

/// A heading's text without a leading number such as `2.` or `2.1`.
fn without_number(text: &[u8]) -> &[u8] {
    let number = text
        .iter()
        .take_while(|&&b| b.is_ascii_digit() || b == b'.')
        .count();
    if text.first().is_some_and(u8::is_ascii_digit) {
        text[number..].trim_ascii_start()
    } else {
        text
    }
}

/// The problems (at most [`MAX_PROBLEMS`], then their number) and warnings of
/// one file's content.
fn examine(
    path: &str,
    bytes: &[u8],
    needle: Option<&Needle>,
    now: SystemTime,
) -> (Vec<ProblemKind>, Vec<ProblemKind>) {
    // Placeholders and headings cannot be found in UTF-16.
    if bytes.starts_with(b"\xFF\xFE") || bytes.starts_with(b"\xFE\xFF") {
        return (vec![ProblemKind::Utf16], Vec::new());
    }
    if is_blank(bytes) {
        return (vec![ProblemKind::Empty], Vec::new());
    }
    let (mut errors, mut warnings) = (Vec::new(), Vec::new());
    if contains(bytes, PLACEHOLDER.as_bytes(), false) {
        errors.push(ProblemKind::Placeholder);
    }
    if let Some(needle) = needle
        && !needle.found_in(bytes)
    {
        errors.push(ProblemKind::TextMissing);
    }
    if security_txt::is_named(path) {
        match std::str::from_utf8(bytes) {
            Ok(text) => {
                for problem in security_txt::validate(text, now) {
                    match problem {
                        security_txt::Problem::Signed
                        | security_txt::Problem::ExpiresTooFar { .. } => {
                            warnings.push(ProblemKind::SecurityTxt(problem));
                        }
                        _ => errors.push(ProblemKind::SecurityTxt(problem)),
                    }
                }
            }
            Err(_) => errors.push(ProblemKind::NotUtf8),
        }
    }
    let more = errors.len().saturating_sub(MAX_PROBLEMS);
    if more > 0 {
        errors.truncate(MAX_PROBLEMS);
        errors.push(ProblemKind::More(more));
    }
    (errors, warnings)
}

/// Whether `needle` occurs in `haystack`, optionally ignoring ASCII case.
pub(super) fn contains(haystack: &[u8], needle: &[u8], ignore_case: bool) -> bool {
    needle.is_empty()
        || haystack.windows(needle.len()).any(|w| {
            if ignore_case {
                w.eq_ignore_ascii_case(needle)
            } else {
                w == needle
            }
        })
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn a_file_with_an_unknown_location_is_refused() {
        let root = Path::new("/repo");
        assert_eq!(location_inside(Ok("/repo/a.md".into()), root), Ok(()));
        for outside in ["/repo-2/a.md", "/etc/passwd", "(unreachable)/repo/a.md"] {
            assert_eq!(
                location_inside(Ok(outside.into()), root),
                Err(ProblemKind::OutsideRepository),
                "{outside}"
            );
        }
        for kind in [ErrorKind::NotFound, ErrorKind::PermissionDenied] {
            assert_eq!(
                location_inside(Err(kind.into()), root),
                Err(ProblemKind::LocationUnknown),
                "{kind}"
            );
        }
    }
}
