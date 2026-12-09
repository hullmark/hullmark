//! Reading `hullmark.toml` from disk.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use hullmark_core::config::{CONFIG_FILE_NAME, MAX_CONFIG_SIZE};
use hullmark_core::{Config, Error};

/// A fresh directory under Cargo's per-target temp directory, removed on drop.
struct TestDir(PathBuf);

// Test helpers: failing to set up the directory must fail the test.
#[allow(clippy::unwrap_used)]
impl TestDir {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("core-config-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn config_path(&self) -> PathBuf {
        self.0.join(CONFIG_FILE_NAME)
    }

    fn write(&self, bytes: impl AsRef<[u8]>) -> PathBuf {
        let path = self.config_path();
        std::fs::write(&path, bytes).unwrap();
        path
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

// Test helper: a wrong result must fail the calling test.
#[allow(clippy::panic)]
fn invalid_message(result: hullmark_core::Result<impl std::fmt::Debug>) -> String {
    match result {
        Err(Error::ConfigInvalid { message, .. }) => message,
        other => panic!("expected ConfigInvalid, got {other:?}"),
    }
}

#[test]
fn missing_file() {
    let dir = TestDir::new();
    assert_eq!(Config::discover_in(&dir.0).unwrap(), None);
    assert!(matches!(
        Config::load(&dir.config_path()),
        Err(Error::ConfigNotFound { .. })
    ));
}

#[test]
fn reads_a_regular_file() {
    let dir = TestDir::new();
    dir.write("offline = true\n");
    let config = Config::discover_in(&dir.0).unwrap().unwrap();
    assert_eq!(config.offline, Some(true));
}

#[test]
fn size_limit_is_inclusive() {
    let dir = TestDir::new();
    let limit = usize::try_from(MAX_CONFIG_SIZE).unwrap();
    let mut text = "offline = true\n".to_owned();
    text.push_str(&"#".repeat(limit - text.len()));
    let path = dir.write(&text);
    assert!(Config::load(&path).is_ok());

    text.push('#');
    dir.write(&text);
    assert!(matches!(
        Config::load(&path),
        Err(Error::ConfigTooLarge { limit, .. }) if limit == MAX_CONFIG_SIZE
    ));
}

#[test]
fn rejects_non_utf8() {
    let dir = TestDir::new();
    let path = dir.write(b"offline = true # \xff\n");
    assert!(invalid_message(Config::load(&path)).contains("UTF-8"));
}

#[test]
fn rejects_a_directory() {
    let dir = TestDir::new();
    std::fs::create_dir(dir.config_path()).unwrap();
    let msg = invalid_message(Config::discover_in(&dir.0));
    assert!(msg.contains("not a regular file"), "{msg}");
}

#[cfg(unix)]
#[test]
fn rejects_a_fifo_without_blocking() {
    let dir = TestDir::new();
    let created = std::process::Command::new("mkfifo")
        .arg(dir.config_path())
        .status();
    if !created.is_ok_and(|s| s.success()) {
        eprintln!("mkfifo is not available; skipping");
        return;
    }
    let msg = invalid_message(Config::discover_in(&dir.0));
    assert!(msg.contains("not a regular file"), "{msg}");
    let msg = invalid_message(Config::load(&dir.config_path()));
    assert!(msg.contains("not a regular file"), "{msg}");
}

#[cfg(unix)]
#[test]
fn symlink_is_rejected_when_discovered_but_allowed_when_explicit() {
    let dir = TestDir::new();
    let target = dir.0.join("real.toml");
    std::fs::write(&target, "offline = true\n").unwrap();
    std::os::unix::fs::symlink(&target, dir.config_path()).unwrap();
    let err = Config::discover_in(&dir.0).unwrap_err();
    assert!(matches!(err, Error::ConfigSymlink { .. }), "{err:?}");
    assert!(err.to_string().contains("symbolic link"), "{err}");
    let config = Config::load(&dir.config_path()).unwrap();
    assert_eq!(config.offline, Some(true));
}

#[cfg(unix)]
#[test]
fn dangling_symlink_is_rejected_when_discovered() {
    let dir = TestDir::new();
    std::os::unix::fs::symlink(dir.0.join("missing.toml"), dir.config_path()).unwrap();
    let err = Config::discover_in(&dir.0).unwrap_err();
    assert!(matches!(err, Error::ConfigSymlink { .. }), "{err:?}");
}
