//! Finding dependency manifests that Syft cannot turn into components.
//!
//! For a directory, Syft takes most dependencies from lock files. A project
//! with, say, a `build.gradle.kts` but no `gradle.lockfile` gives an SBOM
//! without its dependencies, and Syft says nothing. This module looks for
//! such projects. The lists of files that Syft reads come from tests with
//! Syft 1.57.2, not from its documentation.
//!
//! File names and contents are untrusted: the walk and the bytes read have
//! limits, and symbolic links are not followed, except from a lock file to a
//! file below the root (see [`link_target`]).

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ffi::OsString;
use std::fs;
use std::path::{Component, Path, PathBuf};

use crate::file::{ReadError, read_limited};
use crate::osv::YARN_LOCAL_VERSION;
use crate::purl::Purl;
use crate::sbom::Sbom;

/// Levels of directories searched below the root.
pub const MAX_DEPTH: usize = 24;
/// Files and directories looked at in one search.
pub const MAX_ENTRIES: usize = 200_000;
/// Bytes read in one search, over all files (256 MiB).
pub const MAX_READ: u64 = 256 * 1024 * 1024;
/// Bytes of all paths kept in one search (64 MiB).
pub const MAX_PATHS: usize = 64 * 1024 * 1024;
/// Names of Swift packages kept in one search.
const MAX_SWIFT_NAMES: usize = 100_000;
/// Components of the target of a symbolic link; each one is looked up.
const MAX_LINK_COMPONENTS: usize = 64;
/// Largest manifest that is parsed (1 MiB).
const MAX_MANIFEST: u64 = 1024 * 1024;
/// Largest lock file or Xcode project that is searched as text (16 MiB).
const MAX_TEXT: u64 = 16 * 1024 * 1024;

/// Directories not searched: version control, installed packages, build
/// output, and the build logic of Gradle, which is not part of the product.
const SKIPPED_DIRS: [&str; 30] = [
    ".build",
    ".dart_tool",
    ".git",
    ".gradle",
    ".hg",
    ".next",
    ".nox",
    ".nuxt",
    ".output",
    ".pio",
    ".svn",
    ".tox",
    ".venv",
    "Carthage",
    "DerivedData",
    "PackageCache",
    "Pods",
    "SourcePackages",
    "__pycache__",
    "bower_components",
    "build",
    "build-logic",
    "buildSrc",
    "dist",
    "managed_components",
    "node_modules",
    "site-packages",
    "target",
    "vendor",
    "venv",
];

/// What an SBOM can lack: the dependencies of a package manager, Electron or
/// the Go standard library.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Manager {
    Gradle,
    CocoaPods,
    Swift,
    Dart,
    /// npm, Yarn, pnpm and Bun.
    Npm,
    NuGet,
    /// NuGet packages in the older `packages.config`, which Syft does not
    /// read.
    PackagesConfig,
    Python,
    Composer,
    Bundler,
    Cargo,
    /// Syft reads `vcpkg.json`, but only for the project itself.
    Vcpkg,
    /// Syft reads `conan.lock` and `conanfile.txt`, but not `conanfile.py`.
    Conan,
    /// Syft does not read `platformio.ini`.
    PlatformIo,
    /// Syft reads neither `idf_component.yml` nor `dependencies.lock`.
    EspIdf,
    /// Syft does not read the files in `Packages`.
    Unity,
    /// The Electron run time. Apps declare it as a development dependency,
    /// which Syft leaves out, although it ships with them.
    Electron,
    /// The Go standard library, which is part of every Go program. A `go.mod`
    /// gives only the lowest Go version that can build it, and Syft takes the
    /// real one from a compiled program.
    GoStandardLibrary,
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
    /// The number of lock files of npm, Yarn, pnpm and Bun. With
    /// development dependencies only, an SBOM from Syft can have no npm
    /// component although there is one.
    pub npm_locks: usize,
    /// Whether npm development dependencies are declared and the SBOM lists
    /// all of them, as with pnpm.
    pub npm_dev_listed: bool,
    /// The package URLs in the SBOM of the packages that have a
    /// `package.json` in the directory: the npm project itself, the packages
    /// of its workspace and other local ones. The name must be the same, and
    /// for a package that is neither the root of a project nor linked, the
    /// version too; or the SBOM names the directory. Files that were not searched
    /// or read are missing.
    pub npm_own: BTreeSet<Purl>,
}

/// Searches `root` for manifests that declare dependencies but have no lock
/// file that Syft reads. `sbom` is the SBOM that Syft made for `root`:
/// Electron, the Go standard library, npm development dependencies and vcpkg
/// packages are looked up in it. Problems do not fail the search:
/// directories that cannot be read make it incomplete, and a manifest that
/// cannot be read or parsed counts as declaring dependencies. A
/// `package.json` like that with a lock file says nothing about Electron.
///
/// A lock file belongs to a manifest if it lies in the same directory. In
/// addition:
///
/// - npm, Dart, Python and Cargo: in a parent directory (below `root`) whose
///   own manifest declares a workspace;
/// - Gradle: a directory with a settings file, or the topmost one with a
///   build file, is one build with everything below it except other builds.
///   One `gradle.lockfile` with a compile or runtime classpath covers it,
///   since modules without dependencies of their own often have none;
/// - Dart: anywhere, if it lists the package as a local one (`path`);
/// - Swift: anywhere, if it pins every package the manifest names, since the
///   packages of an app are pinned in its Xcode project;
/// - NuGet: `*.deps.json`, which the build writes further down, belongs to
///   the innermost project around it. Packages in a `Directory.Build.props`
///   or `.targets` belong to every project below it, up to the next such
///   file;
/// - Python: also in a `requirements` directory next to the manifest. A
///   virtual environment with packages counts as a lock file, because Syft
///   reads the packages installed in it.
///
/// Nothing is said about a manifest whose lock file may lie in a directory
/// that was not searched because of a limit.
pub fn find_unlocked(root: &Path, sbom: &Sbom) -> Search {
    find_with(root, sbom, &Limits::default())
}

struct Limits {
    depth: usize,
    entries: usize,
    paths: usize,
    read: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            depth: MAX_DEPTH,
            entries: MAX_ENTRIES,
            paths: MAX_PATHS,
            read: MAX_READ,
        }
    }
}

fn find_with(root: &Path, sbom: &Sbom, limits: &Limits) -> Search {
    let (files, walked) = walk(root, limits);
    let reader = Reader {
        root,
        left: Cell::new(limits.read),
        exhausted: Cell::new(false),
    };
    let listed = Listed::new(sbom);
    let mut unlocked = files.unlocked(&reader, &listed);
    let (npm_dev_listed, npm_own) = files.check_npm(&reader, &listed, &mut unlocked);
    let mut found: BTreeMap<Manager, (PathBuf, usize)> = BTreeMap::new();
    for (manager, manifest) in unlocked {
        found
            .entry(manager)
            .and_modify(|(_, others)| *others += 1)
            .or_insert_with(|| (manifest.to_path_buf(), 0));
    }
    let unlocked = (found.into_iter())
        .map(|(manager, (example, others))| Unlocked {
            manager,
            example,
            others,
        })
        .collect();
    Search {
        unlocked,
        complete: walked && !reader.exhausted.get(),
        npm_locks: (files.locks.iter())
            .filter(|lock| lock.manager == Manager::Npm)
            .count(),
        npm_dev_listed,
        npm_own,
    }
}

/// What the SBOM lists.
struct Listed<'a> {
    /// npm and vcpkg packages by package URL type and name.
    packages: BTreeSet<(String, String)>,
    npm: Vec<&'a Purl>,
    go_standard_library: bool,
}

impl<'a> Listed<'a> {
    fn new(sbom: &'a Sbom) -> Self {
        let purls = || sbom.components.iter().filter_map(|c| c.purl.as_ref());
        Self {
            packages: purls()
                .filter(|purl| ["npm", "vcpkg"].contains(&purl.ty()))
                .map(|purl| (purl.ty().to_owned(), purl.full_name()))
                .collect(),
            npm: purls().filter(|purl| purl.ty() == "npm").collect(),
            go_standard_library: sbom.lists_go_standard_library(),
        }
    }

    fn has(&self, ty: &str, name: &str) -> bool {
        self.packages.contains(&(ty.to_owned(), name.to_owned()))
    }
}

/// Reads files below the root until a total size is reached.
struct Reader<'a> {
    root: &'a Path,
    left: Cell<u64>,
    /// Set when a file did not fit; nothing is read after that.
    exhausted: Cell<bool>,
}

impl Reader<'_> {
    fn read(&self, path: &Path, max: u64) -> Option<String> {
        if self.exhausted.get() {
            return None;
        }
        let left = self.left.get();
        match read_limited(&self.root.join(path), max.min(left), false) {
            Ok(bytes) => {
                self.left.set(left.saturating_sub(bytes.len() as u64));
                Some(String::from_utf8_lossy(&bytes).into_owned())
            }
            Err(error) => {
                if left < max && matches!(error, ReadError::TooLarge) {
                    self.exhausted.set(true);
                }
                None
            }
        }
    }
}

/// A lock file, relative to the root.
struct Lock {
    manager: Manager,
    path: PathBuf,
    /// The file to read if `path` is a symbolic link.
    target: Option<PathBuf>,
}

/// Manifests and lock files, relative to the root, in the order found.
#[derive(Default)]
struct Files {
    manifests: Vec<(Manager, PathBuf)>,
    locks: Vec<Lock>,
    /// Directories not searched, or only in part, because of a limit. Those
    /// that cannot be read are not among them: Syft cannot read them either.
    unsearched: Vec<PathBuf>,
}

impl Files {
    /// Ends the walk at a limit in `dir`. Of its files only some may be
    /// known, so its manifests are dropped.
    fn stop(mut self, dir: PathBuf, queue: VecDeque<(PathBuf, usize)>) -> (Self, bool) {
        self.manifests.retain(|(_, path)| parent(path) != dir);
        self.unsearched.push(dir);
        self.unsearched
            .extend(queue.into_iter().map(|(dir, _)| dir));
        (self, false)
    }
}

/// Collects manifests and lock files breadth first, in name order, and
/// whether everything was searched.
fn walk(root: &Path, limits: &Limits) -> (Files, bool) {
    let mut files = Files::default();
    let mut complete = true;
    let mut entries_left = limits.entries;
    let mut paths_left = limits.paths;
    let mut queue = VecDeque::from([(PathBuf::new(), 0)]);
    while let Some((dir, depth)) = queue.pop_front() {
        let Ok(entries) = fs::read_dir(root.join(&dir)) else {
            complete = false;
            continue;
        };
        let mut names: Vec<(OsString, fs::FileType)> = Vec::new();
        for entry in entries {
            if entries_left == 0 {
                return files.stop(dir, queue);
            }
            entries_left -= 1;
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
            let size = path.as_os_str().len();
            let mut lock = None;
            if file_type.is_dir() {
                if matches!(name, ".venv" | "venv") {
                    match has_packages_installed(&root.join(&path), &mut entries_left) {
                        Some(true) => lock = Some((Manager::Python, None)),
                        Some(false) => continue,
                        None => return files.stop(dir, queue),
                    }
                } else if SKIPPED_DIRS.contains(&name) {
                    continue;
                }
            } else if file_type.is_file() {
                let listed = dir.ends_with("requirements")
                    && name.ends_with(".txt")
                    && !is_for_development(name);
                lock = (lock_file(name).or(listed.then_some(Manager::Python)))
                    .map(|manager| (manager, None));
            } else if file_type.is_symlink()
                && let Some(manager) = lock_file(name)
                && let Some(target) = link_target(root, &path)
            {
                lock = Some((manager, Some(target)));
            }
            let is_unity = name == "manifest.json" && dir.ends_with("Packages");
            let manifest = (manifest(name).or(is_unity.then_some(Manager::Unity)))
                .filter(|_| file_type.is_file());
            if lock.is_none() && manifest.is_none() && !file_type.is_dir() {
                continue;
            }
            let target_size = (lock.as_ref())
                .and_then(|(_, target)| Some(target.as_ref()?.as_os_str().len()))
                .unwrap_or(0);
            let Some(left) = paths_left.checked_sub(size + target_size) else {
                return files.stop(dir, queue);
            };
            paths_left = left;
            if let Some((manager, target)) = lock {
                files.locks.push(Lock {
                    manager,
                    path,
                    target,
                });
            } else if let Some(manager) = manifest {
                files.manifests.push((manager, path));
            } else if depth == limits.depth {
                complete = false;
                files.unsearched.push(path);
            } else {
                queue.push_back((path, depth + 1));
            }
        }
    }
    (files, complete)
}

/// Whether a virtual environment has a package besides those that a new one
/// can start with; `None` if there are no entries left to look at. Symbolic
/// links are not followed.
fn has_packages_installed(venv: &Path, entries_left: &mut usize) -> Option<bool> {
    let is_dir = |path: &Path| fs::symlink_metadata(path).is_ok_and(|m| m.is_dir());
    let mut names = |dir: &Path| -> Option<Vec<OsString>> {
        let mut names = Vec::new();
        if is_dir(dir) {
            for entry in fs::read_dir(dir).into_iter().flatten() {
                *entries_left = entries_left.checked_sub(1)?;
                names.extend(entry.map(|e| e.file_name()));
            }
        }
        Some(names)
    };
    // `lib/python3.13/site-packages`, on Windows `Lib/site-packages`.
    for lib in ["lib", "Lib"].map(|name| venv.join(name)) {
        for name in names(&lib)? {
            let mut dir = lib.join(&name);
            if name != "site-packages" {
                if !is_dir(&dir) {
                    continue;
                }
                dir.push("site-packages");
            }
            for package in names(&dir)? {
                let package = package.to_string_lossy();
                let name = (package.strip_suffix(".dist-info"))
                    .or_else(|| package.strip_suffix(".egg-info"))
                    .and_then(|n| n.split('-').next());
                if name.is_some_and(|n| !["pip", "setuptools", "wheel"].contains(&n)) {
                    return Some(true);
                }
            }
        }
    }
    Some(false)
}

/// The file that the symbolic link `link` points to, relative to `root`, if
/// it lies below `root`: Syft follows such links. Every step is checked
/// before the next one, so that nothing outside `root` is touched; links to
/// further links are not followed, nor those with more than
/// [`MAX_LINK_COMPONENTS`].
fn link_target(root: &Path, link: &Path) -> Option<PathBuf> {
    let mut path = parent(link).to_path_buf();
    let target = fs::read_link(root.join(link)).ok()?;
    if target.components().count() > MAX_LINK_COMPONENTS {
        return None;
    }
    for component in target.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir if path.pop() => {}
            Component::Normal(name) => {
                path.push(name);
                let meta = fs::symlink_metadata(root.join(&path)).ok()?;
                if meta.is_symlink() {
                    return None;
                }
            }
            _ => return None,
        }
    }
    let meta = fs::symlink_metadata(root.join(&path)).ok()?;
    meta.is_file().then_some(path)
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
        _ if is_pylock(name) || is_requirements_in(name) => Manager::Python,
        "packages.config" => Manager::PackagesConfig,
        // For every project below the directory.
        _ if SHARED_NUGET.contains(&name) => Manager::NuGet,
        "composer.json" => Manager::Composer,
        "Gemfile" => Manager::Bundler,
        "Cargo.toml" => Manager::Cargo,
        "vcpkg.json" => Manager::Vcpkg,
        "conanfile.py" => Manager::Conan,
        "platformio.ini" => Manager::PlatformIo,
        "idf_component.yml" | "dependencies.lock" => Manager::EspIdf,
        "go.mod" => Manager::GoStandardLibrary,
        _ if is_nuget_project(Path::new(name)) => Manager::NuGet,
        _ => return None,
    })
}

/// The files in which MSBuild looks for settings of all projects below.
const SHARED_NUGET: [&str; 2] = ["Directory.Build.props", "Directory.Build.targets"];

fn is_nuget_project(path: &Path) -> bool {
    (path.extension()).is_some_and(|e| ["csproj", "fsproj", "vbproj"].iter().any(|p| e == *p))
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
        "conan.lock" => Manager::Conan,
        _ if name.ends_with(".deps.json") => Manager::NuGet,
        _ if is_requirements(name) => Manager::Python,
        _ => return None,
    })
}

/// `requirements.txt` and variants, but not those for development only.
fn is_requirements(name: &str) -> bool {
    is_read_as_requirements(name) && !is_for_development(name)
}

/// `requirements.in` and variants, from which pip-tools and uv make a
/// requirements file.
fn is_requirements_in(name: &str) -> bool {
    name.contains("requirements") && name.ends_with(".in") && !is_for_development(name)
}

/// `pylock.toml` or `pylock.<name>.toml`, which Syft does not read.
fn is_pylock(name: &str) -> bool {
    name.starts_with("pylock.") && name.ends_with(".toml") && !is_for_development(name)
}

/// Whether Syft reads a file with this name as a requirements file.
fn is_read_as_requirements(name: &str) -> bool {
    name.contains("requirements") && name.ends_with(".txt")
}

fn is_for_development(name: &str) -> bool {
    const DEVELOPMENT: [&str; 7] = ["dev", "development", "doc", "docs", "lint", "test", "tests"];
    name.split(|c: char| !c.is_ascii_alphanumeric())
        .any(|word| DEVELOPMENT.contains(&word))
}

/// What a requirements file means for an SBOM from Syft.
#[derive(PartialEq, Eq)]
enum Requirements {
    /// Names no packages, only options and local projects, or is a text
    /// about requirements of another kind.
    Empty,
    /// Names packages, none with an exact version, or includes a file that
    /// Syft does not read: Syft takes none.
    Unpinned,
    /// At least one package has an exact version.
    Pinned,
}

fn requirements(text: &str) -> Requirements {
    // UTF-16, as Windows PowerShell 5.1 writes with `>`. Syft cannot read it.
    if text.contains('\0') {
        return Requirements::Unpinned;
    }
    let text = text.trim_start_matches('\u{feff}');
    let mut found = Requirements::Empty;
    let mut is_prose = false;
    // Syft joins lines that end in a backslash.
    let text = text.replace("\\\r\n", " ").replace("\\\n", " ");
    for line in text.lines() {
        // Without the comment and the environment marker, which can hold a
        // `==` of its own.
        let requirement = line.split(['#', ';']).next().unwrap_or_default().trim();
        // Syft does not follow `-r`; it reads the file if its name fits.
        let included = (["-r", "--requirement"].iter())
            .find_map(|option| requirement.strip_prefix(option))
            .map(|file| file.trim_start_matches([' ', '\t', '=']));
        if let Some(file) = included {
            let name = file.rsplit(['/', '\\']).next().unwrap_or(file);
            if !is_read_as_requirements(name) {
                found = Requirements::Unpinned;
            }
            continue;
        }
        // Options and local projects, such as `-e .` and `./libs/a`.
        if requirement.is_empty() || requirement.starts_with(['-', '.', '/']) {
            continue;
        }
        if !is_requirement(requirement) {
            // One word is no sentence; it can be the path of a package.
            is_prose |= requirement.contains(char::is_whitespace);
            continue;
        }
        if is_pinned(requirement) {
            return Requirements::Pinned;
        }
        found = Requirements::Unpinned;
    }
    if is_prose { Requirements::Empty } else { found }
}

/// Whether a line names a package: a URL, or a name followed by nothing, an
/// extra, a version, a URL or an option. "The device shall start" does not.
fn is_requirement(line: &str) -> bool {
    let rest = line
        .trim_start_matches(|c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
    let after = rest.trim_start();
    let is_end = after.is_empty()
        || after.starts_with("--")
        || after.starts_with(['[', '(', '<', '>', '=', '!', '~', '@']);
    line.contains("://") || (rest.len() < line.len() && is_end)
}

/// Whether Syft takes a package from a line: `name[extras]==version`, also
/// with `===`, spaces or options such as `--hash`. It skips `==1.*`, more
/// than one version clause, URLs and variables.
fn is_pinned(requirement: &str) -> bool {
    let spec: String = (requirement.split_whitespace())
        .take_while(|word| !word.starts_with("--"))
        .collect();
    let Some((name, version)) = spec.split_once("==") else {
        return false;
    };
    let name = match name.split_once('[') {
        Some((name, extras)) if extras.ends_with(']') => name,
        _ => name,
    };
    let version = version.strip_prefix('=').unwrap_or(version);
    !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        && version.starts_with(|c: char| c.is_ascii_alphanumeric())
        && !version.contains([',', '$', '*', '<', '>'])
        // A single `!` is the epoch (`1!2.0`).
        && !version.contains("!=")
}

fn parent(path: &Path) -> &Path {
    path.parent().unwrap_or(Path::new(""))
}

impl Files {
    /// The manifests that declare dependencies without a lock file, the
    /// least deeply nested ones first. Stops when `reader` is exhausted:
    /// without the content nothing can be said.
    fn unlocked(&self, reader: &Reader<'_>, listed: &Listed<'_>) -> Vec<(Manager, &Path)> {
        // `None` if the manifest cannot be read.
        let mut swift: BTreeMap<&Path, Option<BTreeSet<String>>> = BTreeMap::new();
        let mut names_left = MAX_SWIFT_NAMES;
        for (_, path) in self.manifests.iter().filter(|(m, _)| *m == Manager::Swift) {
            let packages = (reader.read(path, MAX_TEXT)).map(|text| swift_packages(&text));
            let names = packages.as_ref().map_or(0, BTreeSet::len);
            let Some(left) = names_left.checked_sub(names) else {
                reader.exhausted.set(true);
                return Vec::new();
            };
            names_left = left;
            swift.insert(path, packages);
        }
        // Only the pins that a manifest asks for are kept: a lock file can
        // hold millions of strings.
        let wanted: BTreeSet<&str> = (swift.values().flatten().flatten())
            .map(String::as_str)
            .collect();
        let mut swift_pins: BTreeSet<String> = BTreeSet::new();
        // Directories of the lock files that list dependencies.
        let mut locked: BTreeSet<(Manager, &Path)> = BTreeSet::new();
        let dart: BTreeSet<&Path> = (self.manifests.iter())
            .filter(|(manager, _)| *manager == Manager::Dart)
            .map(|(_, path)| parent(path))
            .collect();
        // Directories of the Dart packages that a lock file has as local ones.
        let mut dart_local: BTreeSet<PathBuf> = BTreeSet::new();
        // Requirements files without exact versions, by project directory.
        let mut unpinned: BTreeMap<&Path, &Path> = BTreeMap::new();
        for lock in &self.locks {
            let mut dir = parent(&lock.path);
            let text = || {
                let file = lock.target.as_ref().unwrap_or(&lock.path);
                reader.read(file, MAX_TEXT).unwrap_or_default()
            };
            match lock.manager {
                Manager::Gradle if !locks_app_dependencies(&text()) => continue,
                Manager::Swift => {
                    swift_pins.extend(pins(&text()).filter(|p| wanted.contains(p.as_str())));
                }
                Manager::Dart => dart_local.extend(
                    (local_dart_packages(&text()))
                        .filter_map(|path| join(dir, path))
                        .filter(|path| dart.contains(path.as_path())),
                ),
                Manager::Python if lock.path.extension().is_some_and(|e| e == "txt") => {
                    if dir.ends_with("requirements") {
                        dir = parent(dir);
                    }
                    let is_read = (lock.path.file_name().and_then(|n| n.to_str()))
                        .is_some_and(is_read_as_requirements);
                    match requirements(&text()) {
                        Requirements::Pinned if is_read => {}
                        Requirements::Pinned | Requirements::Unpinned => {
                            // Not `docs/requirements.txt`.
                            let name = dir.file_name().unwrap_or_default().to_string_lossy();
                            if !is_for_development(&name) {
                                unpinned.entry(dir).or_insert(&lock.path);
                            }
                            continue;
                        }
                        Requirements::Empty => continue,
                    }
                }
                _ => {}
            }
            locked.insert((lock.manager, dir));
        }
        if reader.exhausted.get() {
            return Vec::new();
        }
        let unsearched: BTreeSet<&Path> = self.unsearched.iter().map(PathBuf::as_path).collect();
        // Whether a lock file for `dir` may lie where the walk did not get.
        let unknown = |manager, dir: &Path| match manager {
            // Paths sort by component: what lies below `dir` follows it.
            Manager::Gradle | Manager::NuGet => {
                (unsearched.range(dir..).next()).is_some_and(|d| d.starts_with(dir))
            }
            Manager::Swift => !unsearched.is_empty(),
            Manager::Python => {
                unsearched.contains(dir) || unsearched.contains(dir.join("requirements").as_path())
            }
            _ => false,
        };
        let builds = self.gradle_builds();
        // A lock file belongs to the innermost build around it.
        let locked_builds: BTreeSet<&Path> = (locked.iter())
            .filter(|(manager, _)| *manager == Manager::Gradle)
            .filter_map(|(_, dir)| dir.ancestors().find(|d| builds.contains_key(d)))
            .collect();
        let nuget_projects: BTreeSet<&Path> = (self.manifests.iter())
            .filter(|(manager, path)| *manager == Manager::NuGet && is_nuget_project(path))
            .map(|(_, path)| parent(path))
            .collect();
        let nuget_locked: BTreeSet<&Path> = (self.locks.iter())
            .filter(|lock| lock.manager == Manager::NuGet)
            .filter_map(|lock| {
                let dir = parent(&lock.path);
                if lock.path.ends_with("packages.lock.json") {
                    Some(dir)
                } else {
                    dir.ancestors().find(|d| nuget_projects.contains(d))
                }
            })
            .collect();
        // The files that apply to every project below them: whether they have
        // packages, and whether the one above them may apply too. MSBuild takes
        // only the nearest one, unless that imports the next.
        let shared: BTreeMap<&Path, (bool, bool)> = (self.manifests.iter())
            .filter(|(manager, path)| *manager == Manager::NuGet && !is_nuget_project(path))
            .map(|(manager, path)| {
                let imports = (reader.read(path, MAX_MANIFEST))
                    .is_none_or(|text| text.contains('\0') || text.contains("<Import"));
                let declares = declares_dependencies(*manager, path, reader);
                (path.as_path(), (declares, imports))
            })
            .collect();
        let has_shared_packages = |dir: &Path| {
            (SHARED_NUGET.iter()).any(|name| {
                for dir in dir.ancestors() {
                    match shared.get(dir.join(name).as_path()) {
                        Some((true, _)) => return true,
                        Some((false, false)) => return false,
                        _ => {}
                    }
                }
                false
            })
        };
        let mut workspaces: BTreeMap<(Manager, &Path), bool> = BTreeMap::new();
        let mut unlocked = Vec::new();
        let mut python: BTreeSet<&Path> = BTreeSet::new();
        for (manager, path) in &self.manifests {
            let (manager, path) = (*manager, path.as_path());
            let mut dir = parent(path);
            if manager == Manager::Python && path.extension().is_some_and(|e| e == "in") {
                // As for the requirements files above.
                if dir.ends_with("requirements") {
                    dir = parent(dir);
                }
                if is_for_development(&dir.file_name().unwrap_or_default().to_string_lossy()) {
                    continue;
                }
            }
            if unknown(manager, dir) {
                continue;
            }
            let missing = match manager {
                Manager::Gradle => builds.get(dir) == Some(&path) && !locked_builds.contains(dir),
                Manager::Swift => (swift.get(path).and_then(Option::as_ref))
                    .is_none_or(|packages| !packages.is_subset(&swift_pins)),
                // The projects below are reported instead, if there are any.
                Manager::NuGet if !is_nuget_project(path) => {
                    let below = nuget_projects.range(dir..).next();
                    !below.is_some_and(|project| project.starts_with(dir))
                        && shared.get(path).is_some_and(|(declares, _)| *declares)
                }
                Manager::NuGet | Manager::PackagesConfig => {
                    !nuget_locked.contains(dir)
                        && (declares_dependencies(manager, path, reader)
                            || (manager == Manager::NuGet && has_shared_packages(dir)))
                }
                Manager::Vcpkg => (reader.read(path, MAX_MANIFEST))
                    .is_none_or(|text| lacks_vcpkg_dependencies(path, &text, listed)),
                Manager::GoStandardLibrary => !listed.go_standard_library,
                // Below.
                Manager::EspIdf => false,
                Manager::Dart if dart_local.contains(dir) => false,
                _ => {
                    let covered = dir.ancestors().any(|lock_dir| {
                        locked.contains(&(manager, lock_dir))
                            && (lock_dir == dir
                                || *(workspaces.entry((manager, lock_dir)))
                                    .or_insert_with(|| is_workspace(manager, lock_dir, reader)))
                    });
                    !covered && declares_dependencies(manager, path, reader)
                }
            };
            if reader.exhausted.get() {
                break;
            }
            if missing {
                if manager == Manager::Python {
                    // One warning for a project with several files.
                    unpinned.remove(dir);
                    if !python.insert(dir) {
                        continue;
                    }
                }
                unlocked.push((manager, path));
            }
        }
        unlocked.extend(
            (unpinned.into_iter())
                .filter(|(dir, _)| {
                    !locked.contains(&(Manager::Python, *dir)) && !unknown(Manager::Python, dir)
                })
                .map(|(_, path)| (Manager::Python, path)),
        );
        unlocked.extend(
            (self.esp_idf_projects(reader).into_iter()).map(|path| (Manager::EspIdf, path)),
        );
        unlocked.sort_by_key(|(_, path)| path.components().count());
        unlocked
    }

    /// Adds the npm projects that use Electron to `unlocked` if the SBOM lacks
    /// it, except those that are there for want of a lock file. Returns
    /// [`Search::npm_dev_listed`] and [`Search::npm_own`].
    fn check_npm<'a>(
        &'a self,
        reader: &Reader<'_>,
        listed: &Listed<'_>,
        unlocked: &mut Vec<(Manager, &'a Path)>,
    ) -> (bool, BTreeSet<Purl>) {
        // Paths, and versions by name.
        let mut own_paths = BTreeSet::new();
        let mut own: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        // Names that no published package has here, whatever the version: a
        // version in `package.json` can be newer than the lock file. Without a
        // version, Syft lists a link to a local package.
        let mut own_names: BTreeSet<String> = (listed.npm.iter())
            .filter(|purl| purl.version().is_none())
            .map(|purl| purl.full_name())
            .collect();
        let lock_dirs: BTreeSet<&Path> = (self.locks.iter())
            .filter(|lock| lock.manager == Manager::Npm)
            .map(|lock| parent(&lock.path))
            .collect();
        let without_lock: BTreeSet<&Path> = unlocked.iter().map(|(_, path)| *path).collect();
        let (mut declared, mut missing) = (false, false);
        for (_, path) in self.manifests.iter().filter(|(m, _)| *m == Manager::Npm) {
            // npm omits a package's name from the lock file if it equals the
            // name of its directory. Syft then lists the path instead.
            own_paths.extend(path_names(parent(path)).filter(|name| listed.has("npm", name)));
            let has_lock = !without_lock.contains(path.as_path());
            if !has_lock && listed.npm.is_empty() {
                continue;
            }
            let json = (reader.read(path, MAX_MANIFEST)).and_then(|text| parse_json(&text));
            let Some(json) = json else {
                missing |= has_lock;
                continue;
            };
            let field = |key| Some(json.get(key)?.as_str()?.to_owned());
            if let Some(name) = field("name").filter(|name| listed.has("npm", name)) {
                // The project itself, which Syft takes from its lock file.
                if lock_dirs.contains(parent(path)) {
                    own_names.insert(name.clone());
                }
                own.entry(name).or_default().extend(field("version"));
            }
            if !has_lock {
                continue;
            }
            let packages = |key| {
                (json
                    .get(key)
                    .and_then(serde_json::Value::as_object)
                    .into_iter())
                .flatten()
                .map(|(name, version)| (name.as_str(), version.as_str().unwrap_or_default()))
            };
            for (name, version) in packages("devDependencies") {
                if !["workspace:", "link:", "file:"]
                    .iter()
                    .any(|p| version.starts_with(p))
                {
                    declared = true;
                    missing |= !listed.has("npm", installed_name(name, version));
                }
            }
            let lacks_electron = |(name, version): (&str, &str)| {
                let installed = installed_name(name, version);
                [name, installed]
                    .iter()
                    .any(|n| ["electron", "electron-nightly"].contains(n))
                    && !listed.has("npm", installed)
            };
            if NPM_KINDS.into_iter().flat_map(packages).any(lacks_electron) {
                unlocked.push((Manager::Electron, path));
            }
        }
        let is_own = |purl: &&Purl| {
            let name = purl.full_name();
            own_paths.contains(&name)
                || own.get(&name).is_some_and(|versions| {
                    own_names.contains(&name)
                        || purl.version().is_some_and(|v| {
                            // A published version starts with a digit.
                            versions.contains(v)
                                || v == YARN_LOCAL_VERSION
                                || !v.starts_with(|c: char| c.is_ascii_digit())
                        })
                })
        };
        let own = listed.npm.iter().copied().filter(is_own).cloned().collect();
        (declared && !missing, own)
    }

    /// The ESP-IDF projects with dependencies, each with the first
    /// `idf_component.yml` that has some, or else its `dependencies.lock`. The
    /// component manager writes that file to the directory of the project; the
    /// components are further down.
    fn esp_idf_projects(&self, reader: &Reader<'_>) -> Vec<&Path> {
        let files = || {
            (self.manifests.iter())
                .filter(|(manager, _)| *manager == Manager::EspIdf)
                .map(|(_, path)| path.as_path())
        };
        let (locks, manifests): (Vec<&Path>, Vec<&Path>) =
            files().partition(|path| path.ends_with("dependencies.lock"));
        // Other tools could use this name. One that cannot be read counts.
        let locks: BTreeMap<&Path, &Path> = (locks.into_iter())
            .filter(|path| {
                (reader.read(path, MAX_MANIFEST))
                    .is_none_or(|text| text.contains("manifest_hash:") || text.contains('\0'))
            })
            .map(|path| (parent(path), path))
            .collect();
        let mut projects: BTreeMap<&Path, &Path> = BTreeMap::new();
        for path in manifests {
            let dir = parent(path);
            let project = dir.ancestors().find(|d| locks.contains_key(d));
            if !projects.contains_key(project.unwrap_or(dir))
                && declares_dependencies(Manager::EspIdf, path, reader)
            {
                projects.insert(project.unwrap_or(dir), path);
            }
        }
        for (dir, path) in locks {
            projects.entry(dir).or_insert(path);
        }
        if reader.exhausted.get() {
            return Vec::new();
        }
        projects.into_values().collect()
    }

    /// The directories of Gradle builds, each with its first build file.
    fn gradle_builds(&self) -> BTreeMap<&Path, &Path> {
        let files = || {
            (self.manifests.iter())
                .filter(|(manager, _)| *manager == Manager::Gradle)
                .map(|(_, path)| path.as_path())
        };
        let with_settings: BTreeSet<&Path> = files()
            .filter(|path| {
                path.file_stem()
                    .is_some_and(|n| n.to_string_lossy().starts_with("settings"))
            })
            .map(parent)
            .collect();
        let mut builds: BTreeMap<&Path, &Path> = BTreeMap::new();
        // Breadth first: the topmost file comes first.
        for path in files() {
            let dir = parent(path);
            if with_settings.contains(dir) || !dir.ancestors().any(|d| builds.contains_key(d)) {
                builds.entry(dir).or_insert(path);
            }
        }
        builds
    }
}

/// `dir` with `/` as a lock file in it or above it names it: `a/b/c` and
/// `b/c`, but not `c` or `@scope/c`, which can be names of published packages.
fn path_names(dir: &Path) -> impl Iterator<Item = String> {
    let parts: Vec<_> = (dir.iter())
        .map(|part| part.to_string_lossy().into_owned())
        .collect();
    (0..parts.len().saturating_sub(1))
        .map(move |from| parts[from..].join("/"))
        .filter(|name| !name.starts_with('@'))
}

/// Whether the manifest in `dir` declares a workspace, whose members share
/// its lock file. A search for the word is enough: `"workspaces"` in
/// `package.json`, `workspace:` in `pubspec.yaml`, `[tool.uv.workspace]`
/// and `[workspace]`.
fn is_workspace(manager: Manager, dir: &Path, reader: &Reader<'_>) -> bool {
    let name = match manager {
        Manager::Npm => {
            let pnpm = reader.root.join(dir).join("pnpm-workspace.yaml");
            if fs::symlink_metadata(pnpm).is_ok_and(|m| m.is_file()) {
                return true;
            }
            "package.json"
        }
        Manager::Dart => "pubspec.yaml",
        Manager::Python => "pyproject.toml",
        Manager::Cargo => "Cargo.toml",
        _ => return false,
    };
    (reader.read(&dir.join(name), MAX_MANIFEST)).is_some_and(|text| text.contains("workspace"))
}

/// Whether the manifest names packages that a lock file would list. `true`
/// if it cannot be read or parsed.
fn declares_dependencies(manager: Manager, path: &Path, reader: &Reader<'_>) -> bool {
    let Some(text) = reader.read(path, MAX_MANIFEST) else {
        return true;
    };
    // UTF-16, which Visual Studio reads, for example.
    if text.contains('\0') {
        return true;
    }
    let text = text.trim_start_matches('\u{feff}');
    let line_starts = |prefixes: &[&str]| {
        (text.lines()).any(|line| prefixes.iter().any(|p| line.trim_start().starts_with(p)))
    };
    match manager {
        Manager::Npm => json_has(text, &NPM_KINDS, |_| true),
        // `php` and `ext-*` are not packages.
        Manager::Composer => json_has(text, &["require", "require-dev"], |k| k.contains('/')),
        Manager::Dart => {
            yaml_has_key(text, "dependencies") || yaml_has_key(text, "dev_dependencies")
        }
        Manager::EspIdf => yaml_has_key(text, "dependencies"),
        // A platform brings a framework and its libraries, except `native`,
        // which is the compiler of the computer, often for tests.
        Manager::PlatformIo => {
            let is_native = |line: &str| {
                let value = line.split_once('=').map_or("", |(_, value)| value);
                value.split(';').next().unwrap_or_default().trim() == "native"
            };
            // Other files, which can add libraries.
            line_starts(&["lib_deps", "framework", "extra_configs"])
                || (text.lines().map(str::trim_start))
                    .any(|line| line.starts_with("platform") && !is_native(line))
        }
        // `conan create` uses this one to test the package.
        Manager::Conan if parent(path).ends_with("test_package") => false,
        // `requires`, but not `tool_requires` and `python_requires`.
        Manager::Conan => (text.lines())
            .filter_map(|line| line.split('#').next())
            .any(|code| {
                (code.match_indices("requires"))
                    .any(|(at, _)| !code[..at].ends_with(|c: char| c == '_' || c.is_alphanumeric()))
            }),
        // The modules are parts of the engine.
        Manager::Unity => json_has(text, &["dependencies"], |k| {
            !k.starts_with("com.unity.modules.")
        }),
        Manager::Bundler => line_starts(&["gem ", "gem(", "gemspec"]),
        Manager::NuGet => text.contains("<PackageReference"),
        Manager::PackagesConfig => (text.split("<package").skip(1))
            .any(|rest| rest.starts_with(|c: char| c.is_ascii_whitespace())),
        Manager::Python if path.extension().is_some_and(|e| e == "in") => {
            requirements(text) != Requirements::Empty
        }
        Manager::Python => (text.parse::<toml::Table>()).map_or(true, |t| python_dependencies(&t)),
        Manager::Cargo => (text.parse::<toml::Table>()).map_or(true, |t| cargo_dependencies(&t)),
        Manager::Gradle
        | Manager::CocoaPods
        | Manager::Swift
        | Manager::Vcpkg
        | Manager::Electron
        | Manager::GoStandardLibrary => true,
    }
}

/// The package that a `package.json` installs as `name`: another one if
/// `version` is an alias such as `npm:electron-nightly@22.0.0`. Syft lists it
/// under its own name. In `npm:^22.0.0`, as Yarn writes it, there is no name.
fn installed_name<'a>(name: &'a str, version: &'a str) -> &'a str {
    let Some(target) = version.strip_prefix("npm:") else {
        return name;
    };
    match target.rfind('@') {
        // The scope, without a version.
        Some(0) => target,
        Some(at) => &target[..at],
        None => name,
    }
}

/// The objects of a `package.json` that name packages to install.
const NPM_KINDS: [&str; 3] = ["dependencies", "devDependencies", "optionalDependencies"];

/// Whether a YAML mapping has `key` at the top level: at the start of a line,
/// also in quotes, or anywhere if the mapping is written as `{...}`.
fn yaml_has_key(text: &str, key: &str) -> bool {
    let quotes = ['"', '\''];
    let is_key = |line: &str| {
        (line.trim_start_matches(quotes).strip_prefix(key))
            .is_some_and(|rest| (rest.trim_start_matches(quotes).trim_start()).starts_with(':'))
    };
    text.contains(key)
        && text
            .lines()
            .any(|line| line.starts_with('{') || is_key(line))
}

fn parse_json(text: &str) -> Option<serde_json::Value> {
    serde_json::from_str(text.trim_start_matches('\u{feff}')).ok()
}

/// Whether the `vcpkg.json` in `path` names packages for the product and the
/// SBOM does not list all of them. Those of vcpkg itself and of its packages
/// (`ports`) are not manifests of the product.
fn lacks_vcpkg_dependencies(path: &Path, text: &str, listed: &Listed<'_>) -> bool {
    let of_vcpkg = |c: Component<'_>| {
        ["ports", "vcpkg", "vcpkg_installed"].contains(&&*c.as_os_str().to_string_lossy())
    };
    if path.components().any(of_vcpkg) {
        return false;
    }
    let Some(json) = parse_json(text) else {
        return true;
    };
    let mut names = (json.get("dependencies").and_then(|d| d.as_array()))
        .into_iter()
        .flatten()
        // Tools for the build.
        .filter(|d| d.get("host").and_then(serde_json::Value::as_bool) != Some(true))
        .filter_map(|d| d.as_str().or_else(|| d.get("name")?.as_str()));
    names.any(|name| !listed.has("vcpkg", name))
}

/// The paths of the local packages in a `pubspec.lock`. Packages from Git can
/// have a `path` too, in the repository they come from.
fn local_dart_packages(lock: &str) -> impl Iterator<Item = &str> {
    let mut path = None;
    lock.lines().filter_map(move |line| {
        let field = line.trim_start();
        // A new package: two spaces and its name.
        if line.len() - field.len() <= 2 {
            path = None;
        } else if let Some(value) = field.strip_prefix("path: ") {
            path = Some(value.trim().trim_matches('"'));
        } else if field.trim_end() == "source: path" {
            return path.take();
        }
        None
    })
}

/// `relative`, a path with `/`, below `dir`; `None` if it leaves the root.
fn join(dir: &Path, relative: &str) -> Option<PathBuf> {
    let mut path = dir.to_path_buf();
    for part in relative.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                if !path.pop() {
                    return None;
                }
            }
            name => path.push(name),
        }
    }
    Some(path)
}

/// Whether one of the objects `keys` has a member accepted by `is_package`.
fn json_has(text: &str, keys: &[&str], is_package: fn(&str) -> bool) -> bool {
    let Some(json) = parse_json(text) else {
        return true;
    };
    (keys.iter())
        .filter_map(|key| json.get(key)?.as_object())
        .any(|packages| packages.keys().any(|k| is_package(k)))
}

fn table<'a>(manifest: &'a toml::Table, path: &[&str]) -> Option<&'a toml::Table> {
    path.iter()
        .try_fold(manifest, |t, key| t.get(*key)?.as_table())
}

/// Whether a table of packages names any, except local ones (`path`) and
/// the Python version.
fn has_packages(packages: &toml::Table) -> bool {
    (packages.iter()).any(|(name, spec)| name != "python" && spec.get("path").is_none())
}

fn cargo_dependencies(manifest: &toml::Table) -> bool {
    let kinds = ["dependencies", "dev-dependencies", "build-dependencies"];
    let targets = (table(manifest, &["target"]).into_iter())
        .flat_map(|t| t.values())
        .filter_map(toml::Value::as_table);
    std::iter::once(manifest)
        .chain(targets)
        .flat_map(|t| kinds.map(|kind| table(t, &[kind])))
        .flatten()
        .any(has_packages)
}

/// Dependencies in a `pyproject.toml` (also optional ones, groups, and a
/// list that the build takes from elsewhere), a `Pipfile` or a `pylock.toml`.
fn python_dependencies(manifest: &toml::Table) -> bool {
    let is_filled = |list: &toml::Value| list.as_array().is_some_and(|l| !l.is_empty());
    let project = table(manifest, &["project"]);
    let dynamic = (project.and_then(|p| p.get("dynamic")?.as_array()))
        .is_some_and(|fields| fields.iter().any(|f| f.as_str() == Some("dependencies")));
    let poetry_groups = (table(manifest, &["tool", "poetry", "group"]).into_iter())
        .flat_map(|groups| groups.values())
        .filter_map(|group| group.get("dependencies")?.as_table());
    dynamic
        || manifest.get("packages").is_some_and(is_filled)
        || project
            .and_then(|p| p.get("dependencies"))
            .is_some_and(is_filled)
        || [
            table(manifest, &["project", "optional-dependencies"]),
            table(manifest, &["dependency-groups"]),
        ]
        .into_iter()
        .flatten()
        .any(|lists| lists.values().any(is_filled))
        || [
            table(manifest, &["tool", "poetry", "dependencies"]),
            // The older form of `group.dev`.
            table(manifest, &["tool", "poetry", "dev-dependencies"]),
            table(manifest, &["packages"]),
            table(manifest, &["dev-packages"]),
        ]
        .into_iter()
        .flatten()
        .chain(poetry_groups)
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
        .take(MAX_SWIFT_NAMES + 1)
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
