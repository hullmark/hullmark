//! Finding dependency manifests that Syft cannot turn into components.
//!
//! For a directory, Syft takes most dependencies from lock files. A project
//! with, say, a `build.gradle.kts` but no `gradle.lockfile` gives an SBOM
//! without its dependencies, and Syft says nothing. This module looks for
//! such projects. Which files Syft reads was tried out with Syft 1.57.2 on
//! small directories; the lists here are not taken from its documentation.
//!
//! File names and contents are untrusted: the walk has limits, symbolic
//! links are not followed, and files are read with a size limit.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use crate::file::read_limited;

/// Levels of directories searched below the root.
pub const MAX_DEPTH: usize = 24;
/// Files and directories looked at in one search.
pub const MAX_ENTRIES: usize = 200_000;
/// Largest manifest that is parsed (1 MiB).
const MAX_MANIFEST: u64 = 1024 * 1024;
/// Largest lock file or Xcode project that is searched as text (16 MiB).
const MAX_TEXT: u64 = 16 * 1024 * 1024;

/// Directories not searched: version control, installed packages, build
/// output, and the build logic of Gradle, which is not part of the product.
const SKIPPED_DIRS: [&str; 21] = [
    ".build",
    ".dart_tool",
    ".git",
    ".gradle",
    ".hg",
    ".svn",
    ".venv",
    "Carthage",
    "DerivedData",
    "Pods",
    "SourcePackages",
    "__pycache__",
    "bower_components",
    "build",
    "build-logic",
    "buildSrc",
    "dist",
    "node_modules",
    "target",
    "vendor",
    "venv",
];

/// A package manager whose lock files Syft reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Manager {
    Gradle,
    CocoaPods,
    Swift,
    Dart,
    /// npm, Yarn, pnpm and Bun.
    Npm,
    NuGet,
    Python,
    Composer,
    Bundler,
    Cargo,
}

/// Projects of one package manager whose dependencies Syft does not see.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unlocked {
    pub manager: Manager,
    /// One of the manifests, relative to the searched directory: the least
    /// deeply nested one, then the first by name. Untrusted text.
    pub example: PathBuf,
    /// The number of further projects.
    pub others: usize,
}

/// The result of [`find_unlocked`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Search {
    /// At most one entry per package manager.
    pub unlocked: Vec<Unlocked>,
    /// `false` if a limit was reached or a directory could not be read, so
    /// that there may be more.
    pub complete: bool,
}

/// Searches `root` for manifests that declare dependencies but have no lock
/// file that Syft reads. Problems do not fail the search: directories that
/// cannot be read make it incomplete, and a manifest that cannot be read or
/// parsed counts as declaring dependencies.
///
/// A lock file belongs to a manifest if it lies in the same directory. In
/// addition:
///
/// - npm, Dart, Python and Cargo: in a parent directory (below `root`) whose
///   own manifest declares a workspace;
/// - Gradle: all build files below the topmost one are one project, and one
///   `gradle.lockfile` with a compile or runtime classpath covers it, since
///   modules without dependencies of their own often have none;
/// - Swift: anywhere, if it pins every package the manifest names, since the
///   packages of an app are pinned in its Xcode project;
/// - NuGet: also below the project, where the build writes `*.deps.json`.
pub fn find_unlocked(root: &Path) -> Search {
    find_with(root, MAX_DEPTH, MAX_ENTRIES)
}

fn find_with(root: &Path, max_depth: usize, max_entries: usize) -> Search {
    let (files, complete) = walk(root, max_depth, max_entries);
    let mut found: BTreeMap<Manager, (PathBuf, usize)> = BTreeMap::new();
    for (manager, manifest) in files.unlocked(root) {
        found
            .entry(manager)
            .and_modify(|(_, others)| *others += 1)
            .or_insert((manifest, 0));
    }
    let unlocked = (found.into_iter())
        .map(|(manager, (example, others))| Unlocked {
            manager,
            example,
            others,
        })
        .collect();
    Search { unlocked, complete }
}

/// Manifests and lock files, relative to the root, in the order found.
#[derive(Default)]
struct Files {
    manifests: Vec<(Manager, PathBuf)>,
    locks: Vec<(Manager, PathBuf)>,
}

/// Collects manifests and lock files breadth first, in name order, and
/// whether everything was searched.
fn walk(root: &Path, max_depth: usize, max_entries: usize) -> (Files, bool) {
    let mut files = Files::default();
    let mut complete = true;
    let mut left = max_entries;
    let mut queue = VecDeque::from([(PathBuf::new(), 0)]);
    while let Some((dir, depth)) = queue.pop_front() {
        let Ok(entries) = fs::read_dir(root.join(&dir)) else {
            complete = false;
            continue;
        };
        let mut names: Vec<(OsString, fs::FileType)> = Vec::new();
        for entry in entries {
            if left == 0 {
                return (files, false);
            }
            left -= 1;
            match entry.and_then(|e| Ok((e.file_name(), e.file_type()?))) {
                Ok(named) => names.push(named),
                Err(_) => complete = false,
            }
        }
        names.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        for (name, file_type) in names {
            let path = dir.join(&name);
            // Names that are not UTF-8 are no manifests but may be
            // directories with some.
            let name = name.to_str().unwrap_or_default();
            if file_type.is_dir() {
                if SKIPPED_DIRS.contains(&name) {
                    continue;
                }
                if depth == max_depth {
                    complete = false;
                } else {
                    queue.push_back((path, depth + 1));
                }
            } else if file_type.is_file() {
                if let Some(manager) = manifest(name) {
                    files.manifests.push((manager, path));
                } else if let Some(manager) = lock_file(name) {
                    files.locks.push((manager, path));
                }
            }
        }
    }
    (files, complete)
}

fn manifest(name: &str) -> Option<Manager> {
    Some(match name {
        "build.gradle" | "build.gradle.kts" | "settings.gradle" | "settings.gradle.kts" => {
            Manager::Gradle
        }
        "Podfile" => Manager::CocoaPods,
        "Package.swift" | "project.pbxproj" => Manager::Swift,
        "pubspec.yaml" => Manager::Dart,
        "package.json" => Manager::Npm,
        "pyproject.toml" | "Pipfile" => Manager::Python,
        "composer.json" => Manager::Composer,
        "Gemfile" => Manager::Bundler,
        "Cargo.toml" => Manager::Cargo,
        _ if [".csproj", ".fsproj", ".vbproj"]
            .iter()
            .any(|e| name.ends_with(e)) =>
        {
            Manager::NuGet
        }
        _ => return None,
    })
}

/// Only files that Syft reads: not `npm-shrinkwrap.json`, `bun.lockb`,
/// `gems.locked`, `pylock.toml` or Gradle's `buildscript-gradle.lockfile`.
fn lock_file(name: &str) -> Option<Manager> {
    Some(match name {
        "gradle.lockfile" => Manager::Gradle,
        "Podfile.lock" => Manager::CocoaPods,
        "Package.resolved" | ".package.resolved" => Manager::Swift,
        "pubspec.lock" => Manager::Dart,
        "package-lock.json" | "yarn.lock" | "pnpm-lock.yaml" | "bun.lock" | "deno.lock" => {
            Manager::Npm
        }
        "uv.lock" | "poetry.lock" | "pdm.lock" | "Pipfile.lock" => Manager::Python,
        "composer.lock" => Manager::Composer,
        "Gemfile.lock" | "Gemfile.next.lock" => Manager::Bundler,
        "Cargo.lock" => Manager::Cargo,
        "packages.lock.json" => Manager::NuGet,
        _ if name.ends_with(".deps.json") => Manager::NuGet,
        _ if is_requirements(name) => Manager::Python,
        _ => return None,
    })
}

/// `requirements.txt` and variants, but not those for development only.
fn is_requirements(name: &str) -> bool {
    name.contains("requirements")
        && name.ends_with(".txt")
        && !["dev", "doc", "lint", "test"]
            .iter()
            .any(|w| name.contains(w))
}

fn parent(path: &Path) -> &Path {
    path.parent().unwrap_or(Path::new(""))
}

fn read(path: &Path, max: u64) -> Option<String> {
    let bytes = read_limited(path, max, false).ok()?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

impl Files {
    /// The manifests that declare dependencies without a lock file.
    fn unlocked(&self, root: &Path) -> Vec<(Manager, PathBuf)> {
        // Directories of the lock files that list dependencies.
        let mut locked: BTreeSet<(Manager, &Path)> = BTreeSet::new();
        let mut swift_pins: BTreeSet<String> = BTreeSet::new();
        for (manager, path) in &self.locks {
            let mut dir = parent(path);
            let text = || read(&root.join(path), MAX_TEXT).unwrap_or_default();
            match manager {
                Manager::Gradle if !locks_app_dependencies(&text()) => continue,
                Manager::Swift => swift_pins.extend(pins(&text())),
                // Syft takes only exact versions from these files.
                Manager::Python if path.extension().is_some_and(|e| e == "txt") => {
                    if !text().contains("==") {
                        continue;
                    }
                    if dir.ends_with("requirements") {
                        dir = parent(dir);
                    }
                }
                _ => {}
            }
            locked.insert((*manager, dir));
        }
        let mut gradle_projects: BTreeSet<&Path> = BTreeSet::new();
        let mut workspaces: BTreeMap<(Manager, &Path), bool> = BTreeMap::new();
        let mut unlocked = Vec::new();
        for (manager, path) in &self.manifests {
            let dir = parent(path);
            // Paths sort by component: what lies below `dir` follows it.
            let below = || {
                (locked.range((*manager, dir)..).next())
                    .is_some_and(|(m, lock_dir)| m == manager && lock_dir.starts_with(dir))
            };
            let missing = match manager {
                Manager::Gradle => {
                    // Breadth first: the topmost build file comes first.
                    let nested = dir.ancestors().any(|d| gradle_projects.contains(d));
                    if !nested {
                        gradle_projects.insert(dir);
                    }
                    !nested && !below()
                }
                Manager::Swift => read(&root.join(path), MAX_TEXT).is_none_or(|text| {
                    swift_packages(&text)
                        .iter()
                        .any(|p| !swift_pins.contains(p))
                }),
                Manager::NuGet => !below() && declares_dependencies(*manager, &root.join(path)),
                _ => {
                    let covered = dir.ancestors().any(|lock_dir| {
                        locked.contains(&(*manager, lock_dir))
                            && (lock_dir == dir
                                || *workspaces.entry((*manager, lock_dir)).or_insert_with(|| {
                                    is_workspace(*manager, &root.join(lock_dir))
                                }))
                    });
                    !covered && declares_dependencies(*manager, &root.join(path))
                }
            };
            if missing {
                unlocked.push((*manager, path.clone()));
            }
        }
        unlocked
    }
}

/// Whether the manifest in `dir` declares a workspace, whose members share
/// its lock file. A search for the word is enough: `"workspaces"` in
/// `package.json`, `workspace:` in `pubspec.yaml`, `[tool.uv.workspace]`
/// and `[workspace]`.
fn is_workspace(manager: Manager, dir: &Path) -> bool {
    let name = match manager {
        Manager::Npm if dir.join("pnpm-workspace.yaml").is_file() => return true,
        Manager::Npm => "package.json",
        Manager::Dart => "pubspec.yaml",
        Manager::Python => "pyproject.toml",
        Manager::Cargo => "Cargo.toml",
        _ => return false,
    };
    read(&dir.join(name), MAX_MANIFEST).is_some_and(|text| text.contains("workspace"))
}

/// Whether the manifest names packages that a lock file would list. `true`
/// if it cannot be read or parsed.
fn declares_dependencies(manager: Manager, path: &Path) -> bool {
    let Some(text) = read(path, MAX_MANIFEST) else {
        return true;
    };
    let line_starts = |prefixes: &[&str]| {
        (text.lines()).any(|line| prefixes.iter().any(|p| line.trim_start().starts_with(p)))
    };
    match manager {
        Manager::Npm => json_has(
            &text,
            &["dependencies", "devDependencies", "optionalDependencies"],
            |_| true,
        ),
        // `php` and `ext-*` are not packages.
        Manager::Composer => json_has(&text, &["require", "require-dev"], |k| k.contains('/')),
        Manager::Dart => (text.lines())
            .any(|l| l.starts_with("dependencies:") || l.starts_with("dev_dependencies:")),
        Manager::Bundler => line_starts(&["gem ", "gem(", "gemspec"]),
        Manager::NuGet => text.contains("<PackageReference"),
        Manager::Python | Manager::Cargo => text
            .parse::<toml::Table>()
            .map_or(true, |t| toml_has_dependencies(&t)),
        Manager::Gradle | Manager::CocoaPods | Manager::Swift => true,
    }
}

/// Whether one of the objects `keys` has a member accepted by `is_package`.
fn json_has(text: &str, keys: &[&str], is_package: fn(&str) -> bool) -> bool {
    let text = text.trim_start_matches('\u{feff}');
    let Ok(json) = serde_json::from_str::<serde_json::Value>(text) else {
        return true;
    };
    (keys.iter())
        .filter_map(|key| json.get(key)?.as_object())
        .any(|packages| packages.keys().any(|k| is_package(k)))
}

/// Dependencies in a `Cargo.toml`, `pyproject.toml` or `Pipfile`, except
/// local ones (`path`) and the Python version.
fn toml_has_dependencies(manifest: &toml::Table) -> bool {
    let table = |path: &[&str]| {
        path.iter()
            .try_fold(manifest, |t, key| t.get(*key)?.as_table())
    };
    let has_packages = |t: &toml::Table| {
        (t.iter()).any(|(name, spec)| name != "python" && spec.get("path").is_none())
    };
    let requirements = table(&["project"])
        .and_then(|t| t.get("dependencies")?.as_array())
        .is_some_and(|list| !list.is_empty());
    let kinds = ["dependencies", "dev-dependencies", "build-dependencies"];
    let targets = table(&["target"]).into_iter().flat_map(|t| t.values());
    requirements
        || [
            table(&["tool", "poetry", "dependencies"]),
            table(&["packages"]),
            table(&["dev-packages"]),
        ]
        .into_iter()
        .chain(kinds.map(|kind| table(&[kind])))
        .chain(targets.flat_map(|t| kinds.map(|kind| t.get(kind)?.as_table())))
        .flatten()
        .any(has_packages)
}

/// Whether a `gradle.lockfile` lists a dependency of a compile or runtime
/// classpath that is not for tests. A file can also hold only annotation
/// processors and other tools, or only `empty=...`.
fn locks_app_dependencies(lock: &str) -> bool {
    (lock.lines())
        .filter_map(|line| line.split_once('='))
        .filter(|(package, _)| !package.starts_with('#') && *package != "empty")
        .flat_map(|(_, configurations)| configurations.split(','))
        .map(str::trim)
        .any(|name| {
            let lower = name.to_ascii_lowercase();
            // Kotlin/Native: `iosArm64CompileKlibraries`.
            ["compileclasspath", "runtimeclasspath", "compileklibraries"]
                .iter()
                .any(|end| lower.ends_with(end))
                && !name.starts_with("test")
                && !name.contains("Test")
        })
}

/// The packages that a `Package.swift` or an Xcode project gets by URL or
/// from a registry, as [`swift_identity`]. Local packages have a path.
fn swift_packages(manifest: &str) -> BTreeSet<String> {
    let code: String = (manifest.lines())
        .filter(|line| !line.trim_start().starts_with("//"))
        .flat_map(|line| [line, "\n"])
        .collect();
    ["url:", ".package(id:", "repositoryURL ="]
        .iter()
        .flat_map(|key| {
            code.match_indices(key)
                .map(|(at, _)| &code[at + key.len()..])
        })
        .filter_map(|rest| rest.trim_start().strip_prefix('"')?.split_once('"'))
        // Binary targets are downloads, not packages.
        .filter(|(url, _)| !url.ends_with(".zip"))
        .map(|(url, _)| swift_identity(url))
        .collect()
}

/// Every string of a `Package.resolved` as [`swift_identity`]; the names of
/// the pinned packages are among them in every version of the format.
fn pins(resolved: &str) -> impl Iterator<Item = String> {
    resolved.split('"').skip(1).step_by(2).map(swift_identity)
}

/// The last part of a URL without `.git`, in lower case, as Swift Package
/// Manager identifies packages.
fn swift_identity(url: &str) -> String {
    let url = url.trim_end_matches('/');
    let name = url.rsplit(['/', ':']).next().unwrap_or(url);
    name.strip_suffix(".git")
        .unwrap_or(name)
        .to_ascii_lowercase()
}

#[cfg(test)]
mod tests;
