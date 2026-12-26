//! `hullmark sbom generate`: an SBOM from Syft, written atomically.

use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};

use clap::Args;
use hullmark_core::file::random;
use hullmark_core::sbom::count_components_with_login;
use hullmark_core::{escape_for_terminal, escape_json_for_terminal};

use crate::error::CliError;
use crate::gaps;
use crate::sbom::{SizeArg, emit};
use crate::settings::{Settings, Verbosity};
use crate::stderr;
use crate::syft;

#[derive(Debug, Args)]
pub struct GenerateArgs {
    /// Directory to scan
    #[arg(value_name = "PATH", default_value = ".")]
    path: PathBuf,

    /// Write the SBOM to FILE instead of standard output
    #[arg(short, long, value_name = "FILE")]
    output: Option<PathBuf>,

    /// Replace FILE if it exists
    #[arg(long, requires = "output")]
    force: bool,

    #[command(flatten)]
    size: SizeArg,
}

/// Runs Syft on the directory, checks the result with the SBOM reader and
/// writes it to standard output or to the output file.
pub fn generate(args: &GenerateArgs, settings: &Settings) -> Result<(), CliError> {
    match fs::metadata(&args.path) {
        Ok(meta) if meta.is_dir() => {}
        Ok(_) => return Err(CliError::NotADirectory(args.path.clone())),
        Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
            return Err(CliError::NoSuchDirectory(args.path.clone()));
        }
        Err(source) => {
            return Err(CliError::Core(hullmark_core::Error::Io {
                path: args.path.clone(),
                source,
            }));
        }
    }
    // Checked before Syft runs, which can take minutes.
    if let Some(output) = &args.output {
        check_output(output, args.force)?;
    }
    let exe = syft::find().ok_or(CliError::ToolNotFound("syft"))?;
    let limits = args.size.limits();
    let bytes = syft::scan(
        &exe,
        &args.path,
        settings.offline,
        limits.max_bytes,
        syft::timeout(),
    )?;
    // Check that the result is an SBOM we can read before writing it.
    let (sbom, warnings) = syft::read(&bytes, &limits)?;
    let quiet = settings.verbosity == Verbosity::Quiet;
    // Warning texts are escaped by the reader and start with fixed text.
    for warning in &warnings {
        stderr::line(format!("warning: {warning}"));
    }
    gaps::report(&args.path, &sbom, quiet);
    // The SBOM stays as Syft made it: a changed address could name another
    // package.
    match count_components_with_login(&bytes) {
        Ok(0) => {}
        Ok(n) => {
            let have = if n == 1 { " has" } else { "s have" };
            stderr::line(format!(
                "warning: {n} component{have} an address with a user name, password or token; remove these from the SBOM before you publish it"
            ));
        }
        // It reads fields that the SBOM reader skips, such as a number that
        // is out of range. That is no reason to withhold the SBOM.
        Err(_) => stderr::line(
            "warning: the SBOM could not be searched for passwords in addresses; look for them before you publish it",
        ),
    }
    let Some(output) = &args.output else {
        // The bytes parsed as JSON above. The reader checks that strings
        // are UTF-8 and everything else in JSON is ASCII, so the lossy
        // conversion changes nothing. Names come from the scanned project:
        // escape them for the terminal or CI log without changing the JSON
        // value. Files get Syft's bytes.
        return emit(escape_json_for_terminal(&String::from_utf8_lossy(&bytes)).as_bytes());
    };
    write_atomic(output, &bytes, args.force)?;
    if !quiet {
        let n = sbom.components.len();
        let s = if n == 1 { "" } else { "s" };
        stderr::line(format!(
            "wrote {n} component{s} to {}",
            escape_for_terminal(&output.display().to_string())
        ));
    }
    Ok(())
}

/// The directory that will hold `path`.
fn parent(path: &Path) -> &Path {
    match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    }
}

/// Checks that `path` can be written: its directory exists, it ends in a
/// file name (not `out/` or `out/.`), and it does not exist yet (or, with
/// `force`, is a file or a symbolic link, which is replaced itself and not
/// followed).
pub(crate) fn check_output(path: &Path, force: bool) -> Result<(), CliError> {
    let dir = parent(path);
    if !fs::metadata(dir).is_ok_and(|m| m.is_dir()) {
        return Err(CliError::OutputDirMissing(dir.to_path_buf()));
    }
    // `file_name` ignores a separator at the end.
    let text = path.as_os_str().as_encoded_bytes();
    if !(path.file_name()).is_some_and(|name| text.ends_with(name.as_encoded_bytes())) {
        return Err(CliError::OutputNotAFile(path.to_path_buf()));
    }
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(source) => Err(CliError::Write {
            path: Some(path.to_path_buf()),
            source,
        }),
        Ok(meta) if meta.is_dir() || !(meta.is_file() || meta.is_symlink()) => {
            Err(CliError::OutputNotAFile(path.to_path_buf()))
        }
        Ok(_) if force => Ok(()),
        Ok(_) => Err(CliError::OutputExists(path.to_path_buf())),
    }
}

/// Writes `bytes` to `path` so that the file never holds partial output:
/// first to a new temporary file in the same directory, synced to disk,
/// then moved into place.
///
/// With `force`, `rename` replaces the target (a symbolic link is
/// replaced, not followed). Without it, the temporary file is hard-linked
/// to the target, which fails if the target appeared meanwhile, and then
/// removed. File systems without hard links fall back to checking that the
/// target does not exist and renaming, which leaves a short race window.
/// The temporary file is removed on every error.
pub(crate) fn write_atomic(path: &Path, bytes: &[u8], force: bool) -> Result<(), CliError> {
    let write_err = |source| CliError::Write {
        path: Some(path.to_path_buf()),
        source,
    };
    let (temp, mut file) = create_temp(parent(path)).map_err(write_err)?;
    let result = file
        .write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(write_err)
        .and_then(|()| {
            drop(file);
            commit(&temp, path, force)
        });
    if result.is_err() || !force {
        // After a successful hard link the temporary name is not needed.
        let _ = fs::remove_file(&temp);
    }
    result
}

fn commit(temp: &Path, path: &Path, force: bool) -> Result<(), CliError> {
    let write_err = |source| CliError::Write {
        path: Some(path.to_path_buf()),
        source,
    };
    if force {
        check_output(path, true)?;
        // The file is replaced, not rewritten in place: keep the
        // permissions of a regular file it replaces.
        if let Ok(meta) = fs::symlink_metadata(path)
            && meta.is_file()
        {
            fs::set_permissions(temp, file_mode(&meta)).map_err(write_err)?;
        }
        return fs::rename(temp, path).map_err(write_err);
    }
    match fs::hard_link(temp, path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {
            Err(CliError::OutputExists(path.to_path_buf()))
        }
        Err(_) => {
            check_output(path, false)?;
            fs::rename(temp, path).map_err(write_err)
        }
    }
}

/// The permissions of `meta` without setuid, setgid and sticky bits on Unix,
/// which a freshly written SBOM must not inherit.
#[cfg(unix)]
fn file_mode(meta: &fs::Metadata) -> fs::Permissions {
    use std::os::unix::fs::PermissionsExt;
    fs::Permissions::from_mode(meta.permissions().mode() & 0o777)
}

#[cfg(not(unix))]
fn file_mode(meta: &fs::Metadata) -> fs::Permissions {
    meta.permissions()
}

/// Creates `.hullmark.<pid>-<random>.tmp` in `dir` with `create_new`, trying
/// a few names. The name of the target is not part of it: it can be as long
/// as the file system allows.
fn create_temp(dir: &Path) -> std::io::Result<(PathBuf, File)> {
    let mut last = None;
    for n in 0..100 {
        let pid = std::process::id();
        let temp = dir.join(format!(".hullmark.{pid}-{:016x}.tmp", random(n)));
        match OpenOptions::new().write(true).create_new(true).open(&temp) {
            Ok(file) => return Ok((temp, file)),
            Err(e) if e.kind() == ErrorKind::AlreadyExists => last = Some(e),
            Err(e) => return Err(e),
        }
    }
    Err(last.unwrap_or_else(|| ErrorKind::AlreadyExists.into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        // CARGO_TARGET_TMPDIR exists only for integration tests.
        let dir =
            std::env::temp_dir().join(format!("hullmark-generate-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn entries(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn writes_new_files_and_refuses_existing_ones() {
        let dir = temp_dir("new");
        let out = dir.join("sbom.json");
        write_atomic(&out, b"one", false).unwrap();
        assert_eq!(fs::read(&out).unwrap(), b"one");
        let err = write_atomic(&out, b"two", false).unwrap_err();
        assert!(matches!(err, CliError::OutputExists(_)), "{err}");
        assert_eq!(fs::read(&out).unwrap(), b"one");
        write_atomic(&out, b"three", true).unwrap();
        assert_eq!(fs::read(&out).unwrap(), b"three");
        // No temporary files are left behind.
        assert_eq!(entries(&dir), ["sbom.json"]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_directory_is_reported_before_writing() {
        let dir = temp_dir("missing");
        let err = check_output(&dir.join("no/sbom.json"), false).unwrap_err();
        assert!(matches!(err, CliError::OutputDirMissing(_)), "{err}");
        let err = check_output(&dir, true).unwrap_err();
        assert!(matches!(err, CliError::OutputNotAFile(_)), "{err}");
        fs::write(dir.join("file"), "").unwrap();
        for name in ["new/", "new/.", "file/", ".."] {
            for force in [false, true] {
                let err = check_output(&dir.join(name), force).unwrap_err();
                assert!(matches!(err, CliError::OutputNotAFile(_)), "{name}: {err}");
            }
        }
        check_output(&dir.join("new"), false).unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_longest_file_name_can_be_written() {
        let dir = temp_dir("long");
        let name = "n".repeat(255);
        write_atomic(&dir.join(&name), b"one", false).unwrap();
        write_atomic(&dir.join(&name), b"two", true).unwrap();
        assert_eq!(entries(&dir), [name]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn force_keeps_the_permissions_of_the_replaced_file() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp_dir("mode");
        let out = dir.join("sbom.json");
        fs::write(&out, b"old").unwrap();
        fs::set_permissions(&out, fs::Permissions::from_mode(0o640)).unwrap();
        write_atomic(&out, b"new", true).unwrap();
        assert_eq!(fs::read(&out).unwrap(), b"new");
        let mode = fs::metadata(&out).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o640);
        // Special bits are not copied.
        fs::set_permissions(&out, fs::Permissions::from_mode(0o4755)).unwrap();
        write_atomic(&out, b"newer", true).unwrap();
        let mode = fs::metadata(&out).unwrap().permissions().mode();
        assert_eq!(mode & 0o7777, 0o755);
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn force_replaces_a_symbolic_link_not_its_target() {
        let dir = temp_dir("link");
        fs::write(dir.join("victim"), b"keep").unwrap();
        std::os::unix::fs::symlink("victim", dir.join("link.json")).unwrap();
        let err = write_atomic(&dir.join("link.json"), b"x", false).unwrap_err();
        assert!(matches!(err, CliError::OutputExists(_)), "{err}");
        write_atomic(&dir.join("link.json"), b"new", true).unwrap();
        assert_eq!(fs::read(dir.join("victim")).unwrap(), b"keep");
        let meta = fs::symlink_metadata(dir.join("link.json")).unwrap();
        assert!(meta.is_file());
        assert_eq!(entries(&dir), ["link.json", "victim"]);
        let _ = fs::remove_dir_all(&dir);
    }
}
