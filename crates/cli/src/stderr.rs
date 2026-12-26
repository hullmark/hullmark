//! Messages on standard error.

use std::fmt::Display;
use std::io::Write;

/// Prints `text` and a line break to standard error. A failure is ignored:
/// `eprintln!` panics if standard error is a closed pipe (`2>&1 | head`) or
/// on a full disk, and the exit code would no longer tell the result.
pub fn line(text: impl Display) {
    // One write, so that lines of parallel programs do not mix.
    let _ = std::io::stderr().write_all(format!("{text}\n").as_bytes());
}
