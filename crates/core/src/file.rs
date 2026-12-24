//! Reading untrusted files (regular files only, with a size limit), and
//! random numbers for temporary file names and retry delays.

use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Read};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

/// Why [`read_limited`] failed.
///
/// Deliberately not `#[non_exhaustive]`: callers match every case.
#[derive(Debug)]
pub enum ReadError {
    /// Nothing exists at the path, or a parent of it is not a directory.
    NotFound,
    /// The path is a symbolic link and links were not to be followed.
    Symlink,
    /// A directory, FIFO, device or socket.
    NotRegular,
    /// The file was replaced between the checks and opening it.
    Changed,
    /// The file is larger than the limit.
    TooLarge,
    /// Another I/O error, such as missing permissions.
    Io(io::Error),
}

/// Reads a whole regular file of at most `max` bytes.
///
/// The type is checked before the file is opened, so that a FIFO cannot
/// block, and again on the open handle, which must be the file checked
/// before. The file is opened with `open_for_reading`, so a FIFO or a
/// symbolic link swapped in between the check and the open neither blocks
/// nor is followed where the flags are known; elsewhere the second check
/// still rejects it (a swapped-in FIFO can then block the open).
///
/// A file larger than `max` by its metadata is rejected without opening
/// it; at most `max + 1` bytes are read, so that a growing file cannot make
/// us read without bound.
///
/// # Errors
/// A [`ReadError`] saying why the file was not read.
pub fn read_limited(path: &Path, max: u64, follow_symlinks: bool) -> Result<Vec<u8>, ReadError> {
    read_limited_with_metadata(path, max, follow_symlinks).map(|(bytes, _)| bytes)
}

/// Like [`read_limited`], and also returns the metadata of the opened file
/// (owner and permissions as they were when it was read).
pub(crate) fn read_limited_with_metadata(
    path: &Path,
    max: u64,
    follow_symlinks: bool,
) -> Result<(Vec<u8>, fs::Metadata), ReadError> {
    read_limited_verified(path, max, follow_symlinks, |_| true)
}

/// Like [`read_limited_with_metadata`], and `verify` must accept the
/// opened file before it is read; otherwise [`ReadError::Changed`].
pub(crate) fn read_limited_verified(
    path: &Path,
    max: u64,
    follow_symlinks: bool,
    verify: impl FnOnce(&File) -> bool,
) -> Result<(Vec<u8>, fs::Metadata), ReadError> {
    let before = if follow_symlinks {
        fs::metadata(path)
    } else {
        fs::symlink_metadata(path)
    };
    let before = match before {
        Ok(meta) => meta,
        // `NotADirectory` for `file.json/x`; Windows reports `NotFound`.
        Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
            return Err(ReadError::NotFound);
        }
        Err(e) => return Err(ReadError::Io(e)),
    };
    if before.file_type().is_symlink() {
        return Err(ReadError::Symlink);
    }
    if !before.is_file() {
        return Err(ReadError::NotRegular);
    }
    if before.len() > max {
        return Err(ReadError::TooLarge);
    }
    let file = open_for_reading(path, follow_symlinks).map_err(|e| {
        // With `O_NOFOLLOW`, a link swapped in makes the open fail.
        let swapped = !follow_symlinks
            && e.kind() != ErrorKind::PermissionDenied
            && fs::symlink_metadata(path).is_ok_and(|m| m.is_symlink());
        if swapped {
            ReadError::Changed
        } else {
            ReadError::Io(e)
        }
    })?;
    let after = file.metadata().map_err(ReadError::Io)?;
    if !after.is_file() || !same_file(&before, &after) || !verify(&file) {
        return Err(ReadError::Changed);
    }
    let mut bytes = Vec::new();
    file.take(max.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(ReadError::Io)?;
    if bytes.len() as u64 > max {
        return Err(ReadError::TooLarge);
    }
    Ok((bytes, after))
}

/// Opens `path` for reading without blocking on a FIFO (`O_NONBLOCK`)
/// and, unless `follow_symlinks` is set, without following a final
/// symbolic link (`O_NOFOLLOW`).
///
/// The flags are set where their values are known without the `libc`
/// crate: Linux on x86_64 and aarch64, and macOS. Elsewhere the file is
/// opened normally, so callers must still check the metadata of the
/// opened file, as [`read_limited`] does.
///
/// # Errors
/// The error of the open call; opening a symbolic link without following
/// it fails (`ELOOP` on Linux and macOS).
pub(crate) fn open_for_reading(path: &Path, follow_symlinks: bool) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let flags = if follow_symlinks {
            O_NONBLOCK
        } else {
            O_NONBLOCK | O_NOFOLLOW
        };
        options.custom_flags(flags);
    }
    #[cfg(not(unix))]
    let _ = follow_symlinks;
    options.open(path)
}

/// A hard-to-guess number without a random number crate: the time in
/// nanoseconds and `n`, hashed with the random keys of `RandomState`.
pub fn random(n: u32) -> u64 {
    use std::hash::{BuildHasher, Hasher};
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let mut hasher = std::hash::RandomState::new().build_hasher();
    hasher.write_u128(nanos);
    hasher.write_u32(n);
    hasher.finish()
}

// Flag values from the `libc` crate, which we do not depend on, where we
// know them; 0 (no flag) elsewhere.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const O_NOFOLLOW: i32 = 0x20000;
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
const O_NOFOLLOW: i32 = 0x8000;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
const O_NONBLOCK: i32 = 0x800;
#[cfg(target_os = "macos")]
const O_NOFOLLOW: i32 = 0x100;
#[cfg(target_os = "macos")]
const O_NONBLOCK: i32 = 0x4;
#[cfg(all(
    unix,
    not(target_os = "macos"),
    not(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))
))]
const O_NOFOLLOW: i32 = 0;
#[cfg(all(
    unix,
    not(target_os = "macos"),
    not(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))
))]
const O_NONBLOCK: i32 = 0;

#[cfg(unix)]
fn same_file(a: &fs::Metadata, b: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    a.dev() == b.dev() && a.ino() == b.ino()
}

#[cfg(not(unix))]
fn same_file(_: &fs::Metadata, _: &fs::Metadata) -> bool {
    true
}

#[cfg(all(
    test,
    any(
        target_os = "macos",
        all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )
    )
))]
mod tests {
    use super::*;
    use std::path::PathBuf;

    // Test helper: failing to set up the directory must fail the test.
    #[allow(clippy::unwrap_used)]
    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("hm-file-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn a_fifo_opens_without_blocking() {
        let dir = temp_dir("fifo");
        let fifo = dir.join("fifo");
        let created = std::process::Command::new("mkfifo").arg(&fifo).status();
        if created.is_ok_and(|s| s.success()) {
            // Without O_NONBLOCK this would wait for a writer forever.
            for follow in [true, false] {
                let file = open_for_reading(&fifo, follow).unwrap();
                assert!(!file.metadata().unwrap().is_file());
            }
        } else {
            eprintln!("mkfifo is not available; skipping");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_link_is_followed_only_when_asked() {
        let dir = temp_dir("link");
        let target = dir.join("target");
        fs::write(&target, "x").unwrap();
        let link = dir.join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(open_for_reading(&link, true).is_ok());
        assert!(open_for_reading(&link, false).is_err());
        assert!(open_for_reading(&target, false).is_ok());
        let _ = fs::remove_dir_all(&dir);
    }
}
