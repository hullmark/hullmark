//! Reading untrusted files: regular files only, with a size limit.

use std::fs::{self, File};
use std::io::{self, ErrorKind, Read};
use std::path::Path;

/// Why [`read_limited`] failed.
#[derive(Debug)]
pub(crate) enum ReadError {
    NotFound,
    /// The path is a symbolic link and links were not to be followed.
    Symlink,
    /// A directory, FIFO, device or socket.
    NotRegular,
    /// The file was replaced between the checks and opening it.
    Changed,
    /// The file is larger than the limit.
    TooLarge,
    Io(io::Error),
}

/// Reads a whole regular file of at most `max` bytes.
///
/// The type is checked before the file is opened, so that a FIFO cannot
/// block, and again on the open handle. If a FIFO is swapped in between
/// the check and the open, the open can still block until a writer
/// appears: avoiding that needs `O_NONBLOCK`, which std does not expose
/// without the `libc` crate. The second check then rejects the FIFO.
///
/// At most `max + 1` bytes are read, so that a growing file cannot make us
/// read without bound.
pub(crate) fn read_limited(
    path: &Path,
    max: u64,
    follow_symlinks: bool,
) -> Result<Vec<u8>, ReadError> {
    read_limited_with_metadata(path, max, follow_symlinks).map(|(bytes, _)| bytes)
}

/// Like [`read_limited`], and also returns the metadata of the opened file
/// (owner and permissions as they were when it was read).
pub(crate) fn read_limited_with_metadata(
    path: &Path,
    max: u64,
    follow_symlinks: bool,
) -> Result<(Vec<u8>, fs::Metadata), ReadError> {
    let before = if follow_symlinks {
        fs::metadata(path)
    } else {
        fs::symlink_metadata(path)
    };
    let before = match before {
        Ok(meta) => meta,
        Err(e) if e.kind() == ErrorKind::NotFound => return Err(ReadError::NotFound),
        Err(e) => return Err(ReadError::Io(e)),
    };
    if before.file_type().is_symlink() {
        return Err(ReadError::Symlink);
    }
    if !before.is_file() {
        return Err(ReadError::NotRegular);
    }
    let file = File::open(path).map_err(ReadError::Io)?;
    let after = file.metadata().map_err(ReadError::Io)?;
    if !after.is_file() || !same_file(&before, &after) {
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

#[cfg(unix)]
fn same_file(a: &fs::Metadata, b: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    a.dev() == b.dev() && a.ino() == b.ino()
}

#[cfg(not(unix))]
fn same_file(_: &fs::Metadata, _: &fs::Metadata) -> bool {
    true
}
