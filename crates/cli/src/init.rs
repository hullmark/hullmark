//! `hullmark init`: draft `SECURITY.md` and `.well-known/security.txt`.

use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use clap::Args;
use hullmark_core::escape_for_terminal;
use hullmark_core::policy::{self, Contact, HttpsUrl, Languages, Options, YearMonth};

use crate::diff;
use crate::error::CliError;
use crate::generate::{check_output, write_atomic};
use crate::sbom::emit;
use crate::settings::{Settings, Verbosity};

/// Existing files larger than this are not shown in a diff.
const MAX_DIFF_INPUT: u64 = 1024 * 1024;

#[derive(Debug, Args)]
pub struct InitArgs {
    /// Directory to create the files in
    #[arg(long, value_name = "DIR", default_value = ".")]
    dir: PathBuf,

    /// Where to report vulnerabilities: a mailto: address or an https:// URL
    #[arg(long, value_name = "URI")]
    contact: Option<String>,

    /// https:// URL where SECURITY.md will be published (security.txt Policy)
    #[arg(long, value_name = "URL")]
    policy_url: Option<String>,

    /// https:// URL where security.txt will be published (Canonical)
    #[arg(long, value_name = "URL")]
    canonical: Option<String>,

    /// Languages for reports, as comma-separated language tags [default: en]
    #[arg(long, value_name = "TAGS")]
    languages: Option<String>,

    /// Last month of security updates
    #[arg(long, value_name = "YYYY-MM")]
    support_until: Option<String>,

    /// Replace existing files
    #[arg(long)]
    force: bool,

    /// Show the changes as a diff and write nothing
    #[arg(long)]
    dry_run: bool,
}

/// Drafts the files and writes them, or shows a diff with `--dry-run`.
/// The README section is printed to standard output.
pub fn run(args: &InitArgs, settings: &Settings) -> Result<(), CliError> {
    let options = Options {
        contact: args.contact.as_deref().map(Contact::parse).transpose()?,
        policy_url: (args.policy_url.as_deref())
            .map(|u| HttpsUrl::parse("policy URL", u))
            .transpose()?,
        canonical: (args.canonical.as_deref())
            .map(|u| HttpsUrl::parse("canonical URL", u))
            .transpose()?,
        languages: args
            .languages
            .as_deref()
            .map(Languages::parse)
            .transpose()?,
        support_until: (args.support_until.as_deref())
            .map(YearMonth::parse)
            .transpose()?,
    };
    match fs::metadata(&args.dir) {
        Ok(meta) if meta.is_dir() => {}
        Ok(_) => return Err(CliError::NotADirectory(args.dir.clone())),
        Err(e) if e.kind() == ErrorKind::NotFound => {
            return Err(CliError::OutputDirMissing(args.dir.clone()));
        }
        Err(source) => {
            return Err(CliError::Write {
                path: Some(args.dir.clone()),
                source,
            });
        }
    }
    let now = SystemTime::now();
    let quiet = settings.verbosity == Verbosity::Quiet;
    if let (Some(month), Some(text)) = (options.support_until, &args.support_until)
        && month.ended_before(now)
        && !quiet
    {
        // The text passed YearMonth::parse, so it is only digits and `-`.
        eprintln!("warning: --support-until {text} is in the past");
    }
    let drafts = policy::draft(&options, now);
    let well_known = args.dir.join(".well-known");
    let has_well_known = check_well_known(&well_known)?;
    let files = [
        (
            "SECURITY.md",
            args.dir.join("SECURITY.md"),
            &drafts.security_md,
        ),
        (
            ".well-known/security.txt",
            well_known.join("security.txt"),
            &drafts.security_txt,
        ),
    ];
    // Check both files before writing either.
    let mut existing = Vec::new();
    for (name, path, _) in &files {
        if *name == "SECURITY.md" || has_well_known {
            check_output(path, args.force || args.dry_run)?;
        }
        if fs::symlink_metadata(path).is_ok() {
            existing.push(*name);
        }
    }
    if args.dry_run {
        let mut out = String::new();
        for (name, path, text) in &files {
            out.push_str(&diff::unified(
                name,
                read_for_diff(path, quiet)?.as_deref(),
                text,
            ));
        }
        emit(out.as_bytes())?;
        if !quiet {
            for name in existing.iter().filter(|_| !args.force) {
                eprintln!("note: {name} exists; pass --force to replace it");
            }
            eprintln!("note: dry run, nothing was written");
        }
    } else {
        if !has_well_known {
            fs::create_dir(&well_known).map_err(|source| CliError::Write {
                path: Some(well_known.clone()),
                source,
            })?;
        }
        let [(_, md_path, md), (_, txt_path, txt)] = &files;
        let result = write_atomic(md_path, md.as_bytes(), args.force).and_then(|()| {
            // `.well-known` is checked again just before writing into it.
            let second = check_well_known(&well_known)
                .and_then(|_| write_atomic(txt_path, txt.as_bytes(), args.force));
            if second.is_err() && !existing.contains(&"SECURITY.md") {
                // Undo the file this run created; a replaced one stays.
                let _ = fs::remove_file(md_path);
            }
            second
        });
        if result.is_err() && !has_well_known {
            // Removed only if empty; a link is not followed.
            let _ = fs::remove_dir(&well_known);
        }
        result?;
        if !quiet {
            for (name, _, _) in &files {
                eprintln!("wrote {name}");
            }
        }
    }
    if !quiet {
        let left = files
            .iter()
            .map(|(_, _, text)| text.matches(policy::PLACEHOLDER).count())
            .sum::<usize>()
            + drafts.support_period.matches(policy::PLACEHOLDER).count();
        if left > 0 {
            eprintln!("{left} placeholders to fill in: search for \"[REPLACE:\"");
        }
        eprintln!("A \"Support period\" section for your README:");
    }
    emit(drafts.support_period.as_bytes())
}

/// Whether `.well-known` exists. A symbolic link there is refused, so that
/// files are never written through a link in the project.
fn check_well_known(path: &Path) -> Result<bool, CliError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_symlink() => Err(CliError::LinkedDirectory(path.to_path_buf())),
        Ok(meta) if meta.is_dir() => Ok(true),
        Ok(_) => Err(CliError::FileInTheWay(path.to_path_buf())),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(source) => Err(CliError::Write {
            path: Some(path.to_path_buf()),
            source,
        }),
    }
}

/// The text of an existing regular file for the diff, or `None`. A symbolic
/// link is never read (it may point at a file we must not print); it and
/// files over 1 MiB or not UTF-8 are diffed as if empty, with a note.
fn read_for_diff(path: &Path, quiet: bool) -> Result<Option<String>, CliError> {
    let io_err = |source| {
        CliError::Core(hullmark_core::Error::Io {
            path: path.to_path_buf(),
            source,
        })
    };
    let before = match fs::symlink_metadata(path) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(io_err(e)),
        Ok(meta) => meta,
    };
    let mut text = None;
    if before.is_file() && before.len() <= MAX_DIFF_INPUT {
        let file = open_no_follow(path).map_err(io_err)?;
        let after = file.metadata().map_err(io_err)?;
        if same_file(&before, &after) {
            let mut bytes = Vec::new();
            file.take(MAX_DIFF_INPUT + 1)
                .read_to_end(&mut bytes)
                .map_err(io_err)?;
            if bytes.len() as u64 <= MAX_DIFF_INPUT {
                text = String::from_utf8(bytes).ok();
            }
        }
    }
    if text.is_none() && !quiet {
        eprintln!(
            "note: the content of {} is not shown (a symbolic link, larger than 1 MiB or not UTF-8)",
            escape_for_terminal(&path.display().to_string())
        );
    }
    Ok(Some(text.unwrap_or_default()))
}

/// Opens `path` for reading without following a final symbolic link and
/// without blocking on a FIFO, where we know the flag values: Linux on
/// x86_64 and aarch64, and macOS (values from the `libc` crate, which we
/// do not depend on). Elsewhere [`same_file`] still detects a swapped file
/// after opening, but a FIFO swapped in can block the open.
fn open_no_follow(path: &Path) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(NO_FOLLOW_NON_BLOCK);
    }
    options.open(path)
}

/// `O_NOFOLLOW | O_NONBLOCK`.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const NO_FOLLOW_NON_BLOCK: i32 = 0x20000 | 0x800;
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
const NO_FOLLOW_NON_BLOCK: i32 = 0x8000 | 0x800;
#[cfg(target_os = "macos")]
const NO_FOLLOW_NON_BLOCK: i32 = 0x100 | 0x4;
#[cfg(all(
    unix,
    not(target_os = "macos"),
    not(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))
))]
const NO_FOLLOW_NON_BLOCK: i32 = 0;

/// Whether the opened file is the one checked before (it was not swapped
/// for a link target in between).
#[cfg(unix)]
fn same_file(before: &fs::Metadata, after: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    before.dev() == after.dev() && before.ino() == after.ino()
}

#[cfg(not(unix))]
fn same_file(_before: &fs::Metadata, after: &fs::Metadata) -> bool {
    after.is_file()
}
