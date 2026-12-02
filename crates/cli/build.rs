//! Embeds the commit hash and commit date into `hullmark --version`.
//!
//! Uses the commit date rather than the build time so that builds of the
//! same commit are reproducible. Any failure (no git, no repository, a
//! source archive) yields "unknown"; the build never fails because of it.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const GIT_TIMEOUT: Duration = Duration::from_secs(10);

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    let root = workspace_root();
    let git_dir = root.as_ref().map(|r| r.join(".git"));
    let in_repo = git_dir.as_ref().is_some_and(|d| d.exists());
    if let Some(dir) = git_dir.as_ref().filter(|_| in_repo) {
        watch_git(dir);
    }

    let info = root.filter(|_| in_repo).and_then(|root| {
        let commit = git(&root, &["rev-parse", "--short=12", "HEAD"])?;
        let date = git(
            &root,
            &["show", "-s", "--no-show-signature", "--format=%cs", "HEAD"],
        )?;
        let commit_ok = !commit.is_empty() && commit.bytes().all(|b| b.is_ascii_hexdigit());
        (commit_ok && is_date(&date)).then_some((commit, date))
    });
    let (commit, date) = info.unwrap_or_else(|| ("unknown".to_owned(), "unknown".to_owned()));
    println!("cargo:rustc-env=HULLMARK_COMMIT={commit}");
    println!("cargo:rustc-env=HULLMARK_COMMIT_DATE={date}");
}

/// The workspace root is two levels above this crate's manifest.
fn workspace_root() -> Option<PathBuf> {
    let manifest = std::env::var_os("CARGO_MANIFEST_DIR")?;
    Path::new(&manifest)
        .parent()
        .and_then(Path::parent)
        .map(Path::to_path_buf)
}

/// Re-run the build script when HEAD moves or the current branch changes.
fn watch_git(git_dir: &Path) {
    let head = git_dir.join("HEAD");
    if !head.is_file() {
        // `.git` is a file in worktrees and submodules; watch it as is.
        println!("cargo:rerun-if-changed={}", git_dir.display());
        return;
    }
    println!("cargo:rerun-if-changed={}", head.display());
    let mut watched = vec![
        git_dir.join("logs").join("HEAD"),
        git_dir.join("packed-refs"),
    ];
    let target = std::fs::read_to_string(&head).unwrap_or_default();
    if let Some(reference) = target.trim().strip_prefix("ref: ") {
        watched.push(git_dir.join(reference));
    }
    for path in watched.iter().filter(|p| p.is_file()) {
        println!("cargo:rerun-if-changed={}", path.display());
    }
}

/// Runs git with an argument array and a timeout; returns trimmed stdout.
fn git(root: &Path, args: &[&str]) -> Option<String> {
    let mut child = Command::new("git")
        .args(args)
        .current_dir(root)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => break,
            Ok(None) if start.elapsed() < GIT_TIMEOUT => {
                std::thread::sleep(Duration::from_millis(20));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
    let mut out = String::new();
    std::io::Read::read_to_string(&mut child.stdout.take()?, &mut out).ok()?;
    Some(out.trim().to_owned())
}

/// Checks the YYYY-MM-DD shape.
fn is_date(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 10
        && b.iter().enumerate().all(|(i, c)| {
            if i == 4 || i == 7 {
                *c == b'-'
            } else {
                c.is_ascii_digit()
            }
        })
}
