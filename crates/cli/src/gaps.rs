//! Warnings about dependencies that an SBOM from Syft does not include.

use std::path::Path;

use hullmark_core::escape_for_log_line;
use hullmark_core::manifests::{
    MAX_DEPTH, MAX_ENTRIES, MAX_READ, Manager, Search, Unlocked, find_unlocked,
};
use hullmark_core::sbom::{Component, Ecosystem, Origin, Sbom};

use crate::stderr;

/// Syft's setting for npm development dependencies (Syft 1.57).
const NPM_DEV_ENV: &str = "SYFT_JAVASCRIPT_INCLUDE_DEV_DEPENDENCIES";

/// Prints what `sbom`, which Syft made for `dir`, leaves out: warnings
/// about projects without a lock file, Electron and the Go standard library,
/// also with `quiet`, because the vulnerability check cannot see them, and a
/// note about npm development dependencies.
pub fn report(dir: &Path, sbom: &Sbom, quiet: bool) {
    let search = find_unlocked(dir, sbom);
    print(&warnings(&search));
    if !quiet {
        npm_note(&search, sbom);
    }
}

/// Like [`report`], for `vulns`: also prints the warnings of
/// [`no_dependencies`], and marks the npm packages of `dir` in `sbom`, so
/// that they do not count as dependencies. `dir` is `None` for an SBOM file.
/// Returns the warnings, escaped and without `warning: `.
pub fn mark_and_report(dir: Option<&Path>, sbom: &mut Sbom, quiet: bool) -> Vec<String> {
    let mut lines = Vec::new();
    let mut reported: Vec<Manager> = Vec::new();
    if let Some(dir) = dir {
        let search = find_unlocked(dir, sbom);
        reported = search.unlocked.iter().map(|u| u.manager).collect();
        sbom.mark_npm_packages(&search.npm_own);
        lines = warnings(&search);
        print(&lines);
        // The warning about it names the variable too.
        if !quiet && !sbom.lacks_npm_dependencies() {
            npm_note(&search, sbom);
        }
    }
    // Also after other warnings: they can be about another project.
    let more = no_dependencies(sbom, &reported);
    print(&more);
    lines.extend(more);
    lines
}

fn print(warnings: &[String]) {
    for warning in warnings {
        stderr::line(format!("warning: {warning}"));
    }
}

/// Whether [`NPM_DEV_ENV`] is on, so that advice to set it would not help.
fn lists_npm_dev() -> bool {
    std::env::var(NPM_DEV_ENV)
        .is_ok_and(|v| ["1", "t", "true"].contains(&v.to_ascii_lowercase().as_str()))
}

/// Prints the note about npm development dependencies, unless it is needless.
fn npm_note(search: &Search, sbom: &Sbom) {
    // Whoever has set the variable, to any value, knows about it.
    let decided = std::env::var_os(NPM_DEV_ENV).is_some_and(|v| !v.is_empty());
    // The warning about Electron names the variable too. With several lock
    // files, a package that one project has can be missing for another.
    let electron = (search.unlocked.iter()).any(|u| u.manager == Manager::Electron);
    let needless = search.npm_locks <= 1 && (electron || search.npm_dev_listed);
    let npm =
        search.npm_locks > 0 || (sbom.components.iter()).any(|c| c.ecosystem == Ecosystem::Npm);
    if !decided && npm && !needless {
        stderr::line(format!(
            "note: Syft leaves out npm development dependencies (devDependencies) by default. If any of them end up in your product, or if you use Yarn workspaces, where Syft can then also miss run-time dependencies, set the environment variable {NPM_DEV_ENV}=true and run this again"
        ));
    }
}

/// The warnings, without the path of the searched directory: they become part
/// of reports that are published, and the path can be an absolute one.
fn warnings(search: &Search) -> Vec<String> {
    let mut lines: Vec<String> = search.unlocked.iter().map(warning).collect();
    if !search.complete {
        lines.push(format!(
            "the directory was searched only in part for projects without a lock file (unreadable directory, or over a limit such as {MAX_ENTRIES} entries, {MAX_DEPTH} levels or {} MiB read); the SBOM may lack more dependencies",
            MAX_READ / (1024 * 1024)
        ));
    }
    lines
}

fn warning(unlocked: &Unlocked) -> String {
    let (name, reason, fix) = explain(unlocked.manager);
    let more = match unlocked.others {
        0 => String::new(),
        1 => " and 1 more project".to_owned(),
        n => format!(" and {n} more projects"),
    };
    let project = escape_for_log_line(&unlocked.example.display().to_string());
    if !vulns_looks_up(unlocked.manager) {
        return format!(
            "the SBOM lacks {name} dependencies of {project}{more}: {reason}. {fix} `hullmark vulns` does not check {name} packages, even if the SBOM lists them, so look up the security advisories of each library yourself."
        );
    }
    let single = [Manager::Electron, Manager::GoStandardLibrary];
    let (lacks, them) = if single.contains(&unlocked.manager) {
        let use_ = if unlocked.others == 0 { "uses" } else { "use" };
        (format!("{name}, which {project}{more} {use_}"), "it")
    } else {
        (format!("{name} dependencies of {project}{more}"), "them")
    };
    format!("the SBOM lacks {lacks}, so `hullmark vulns` cannot check {them}: {reason}. {fix}")
}

/// Warnings if `sbom` lists no dependency at all, none of its Dart projects
/// or none of its npm packages, or only one package that can be the product. Syft lists most
/// projects without marking them, so the SBOM of a project without a lock
/// file can look like one whose dependencies were checked. Nothing is said
/// again about Dart and Go if `reported`, the managers of the warnings about
/// the directory, has them.
fn no_dependencies(sbom: &Sbom, reported: &[Manager]) -> Vec<String> {
    let mut lines = Vec::new();
    if sbom.lacks_npm_dependencies() {
        let advice = if lists_npm_dev() {
            ". If there are any, update the lock file".to_owned()
        } else {
            format!(
                ": Syft leaves out npm development dependencies by default. If there are any, set the environment variable {NPM_DEV_ENV}=true and run this again. If they are still missing, update the lock file"
            )
        };
        lines.push(format!(
            "the SBOM lists npm packages from this directory, but no npm dependencies. Any that they have are missing and were not checked{advice}"
        ));
    }
    lines.extend(no_other_dependencies(sbom, reported).map(str::to_owned));
    let has = |is: fn(&Sbom, &Component) -> bool| sbom.components.iter().any(|c| is(sbom, c));
    if lines.is_empty()
        && reported.is_empty()
        && has(|_, c| c.origin == Origin::NodeModules)
        && !has(Sbom::may_be_dependency)
    {
        lines.push("the SBOM lists Go programs that npm installed in node_modules, but no dependencies of the product. Any that it has are missing and were not checked: make sure that their lock file exists, and create the SBOM again".to_owned());
    }
    if sbom.lists_go_modules()
        && !sbom.lists_go_standard_library()
        && !reported.contains(&Manager::GoStandardLibrary)
    {
        lines.push("the SBOM lists Go modules, but not the Go standard library, so it was not checked: tools such as Syft find its version only in a compiled program. Build the program as you release it, and create the SBOM from a directory that contains it".to_owned());
    }
    lines
}

fn no_other_dependencies(sbom: &Sbom, reported: &[Manager]) -> Option<&'static str> {
    let components = || sbom.components.iter();
    let is_other = |c: &Component| sbom.may_be_dependency(c) || c.origin == Origin::NpmPackage;
    let lacks_dart = sbom.lacks_dart_dependencies();
    if lacks_dart && !reported.contains(&Manager::Dart) {
        return Some(if components().any(is_other) {
            "the SBOM lists a Dart or Flutter project, but no packages from a pubspec.lock. Any dependencies the project has are missing and were not checked: make sure that pubspec.lock exists, and create the SBOM again"
        } else {
            "the SBOM lists only Dart or Flutter projects, no dependencies. Any that they have are missing and were not checked: make sure that pubspec.lock exists, and create the SBOM again"
        });
    }
    if !lacks_dart && components().any(|c| sbom.is_product(c)) && !components().any(is_other) {
        return Some(
            "the SBOM lists only the product itself, no dependencies. If the product has any, make sure that their lock file exists, and create the SBOM again",
        );
    }
    let is_local = |c: &Component| {
        matches!(
            c.origin,
            Origin::Project | Origin::DartPackage | Origin::NpmPackage | Origin::NodeModules
        )
    };
    sbom.may_list_only_the_product().then_some(if components().any(is_local) {
        "the SBOM lists only one package that is not from the scanned directory (GitHub Actions not counted). If it is your own product, any dependencies it has are missing and were not checked: make sure that their lock file exists, and create the SBOM again"
    } else {
        "the SBOM lists only one package (GitHub Actions not counted). If it is your own product, any dependencies it has are missing and were not checked: make sure that their lock file exists, and create the SBOM again"
    })
}

/// Whether `vulns` looks up the packages once they are in the SBOM. OSV does
/// not cover the others, or Hullmark does not support them.
fn vulns_looks_up(manager: Manager) -> bool {
    // Every manager is named, so that a new one needs a decision.
    match manager {
        Manager::Gradle
        | Manager::Swift
        | Manager::Dart
        | Manager::Npm
        | Manager::NuGet
        | Manager::PackagesConfig
        | Manager::Python
        | Manager::Composer
        | Manager::Bundler
        | Manager::Cargo
        | Manager::Electron
        | Manager::GoStandardLibrary => true,
        Manager::CocoaPods
        | Manager::Vcpkg
        | Manager::Conan
        | Manager::PlatformIo
        | Manager::EspIdf
        | Manager::Unity => false,
    }
}

/// The name of the package manager, why Syft finds nothing, and what to do.
fn explain(manager: Manager) -> (&'static str, &'static str, &'static str) {
    match manager {
        Manager::Gradle => (
            "Gradle",
            "Syft needs a gradle.lockfile, and none lists the libraries of the app",
            "Turn on dependency locking: https://github.com/hullmark/hullmark/blob/main/docs/commands/sbom.md#gradle-and-android",
        ),
        Manager::CocoaPods => (
            "CocoaPods",
            "Syft needs Podfile.lock, which is missing",
            "Run `pod install` and create the SBOM again.",
        ),
        Manager::Swift => (
            "Swift package",
            "Syft needs a Package.resolved, and none lists all of them",
            "Resolve the packages in Xcode or run `swift package resolve`.",
        ),
        Manager::Dart => (
            "Dart",
            "Syft needs pubspec.lock, which is missing",
            "Run `dart pub get` or `flutter pub get`, or scan the directory that has the lock file.",
        ),
        Manager::Npm => (
            "npm",
            "Syft needs package-lock.json, yarn.lock, pnpm-lock.yaml or bun.lock, and there is none",
            "Install the packages with your package manager, or scan the directory that has the lock file.",
        ),
        Manager::NuGet => (
            "NuGet",
            "Syft needs packages.lock.json, which is missing",
            "Set `RestorePackagesWithLockFile` to `true` in the project file and run `dotnet restore`.",
        ),
        Manager::PackagesConfig => (
            "NuGet",
            "Syft does not read packages.config",
            "Move the packages to PackageReference and create packages.lock.json, or add them to the SBOM by hand.",
        ),
        Manager::Python => (
            "Python",
            "Syft needs uv.lock, poetry.lock, pdm.lock, Pipfile.lock or a requirements.txt with exact versions (==), not pylock.toml or requirements.in, and there is none",
            "Create one with your package manager, or scan the directory that has it.",
        ),
        Manager::Composer => (
            "Composer",
            "Syft needs composer.lock, which is missing",
            "Run `composer update`.",
        ),
        Manager::Bundler => (
            "Bundler",
            "Syft needs Gemfile.lock, which is missing",
            "Run `bundle lock`.",
        ),
        Manager::Cargo => (
            "Cargo",
            "Syft needs Cargo.lock, which is missing",
            "Run `cargo generate-lockfile`, or scan the directory that has the lock file.",
        ),
        Manager::Vcpkg => (
            "vcpkg",
            "Syft reads only the name and version of the project from vcpkg.json",
            "Add them to the SBOM from the vcpkg.spdx.json that vcpkg writes for each package it installs.",
        ),
        Manager::Conan => (
            "Conan",
            "Syft does not read conanfile.py, and there is no conan.lock",
            "Run `conan lock create .` and create the SBOM again.",
        ),
        Manager::PlatformIo => (
            "PlatformIO",
            "Syft does not read platformio.ini",
            "Add them to the SBOM by hand (see https://github.com/hullmark/hullmark/blob/main/docs/commands/sbom.md#packages-that-vulns-does-not-check).",
        ),
        Manager::EspIdf => (
            "ESP-IDF",
            "Syft reads neither idf_component.yml nor dependencies.lock",
            "Add them to the SBOM by hand (see https://github.com/hullmark/hullmark/blob/main/docs/commands/sbom.md#packages-that-vulns-does-not-check).",
        ),
        Manager::Unity => (
            "Unity",
            "Syft does not read Packages/manifest.json",
            "Add them to the SBOM by hand (see https://github.com/hullmark/hullmark/blob/main/docs/commands/sbom.md#packages-that-vulns-does-not-check).",
        ),
        Manager::Electron if lists_npm_dev() => (
            "Electron",
            "it ships with the app, but Syft does not find it in the lock file",
            "Update the lock file and run this again.",
        ),
        Manager::Electron => (
            "Electron",
            "it ships with the app, but Syft leaves out npm development dependencies by default",
            "Set the environment variable SYFT_JAVASCRIPT_INCLUDE_DEV_DEPENDENCIES=true and run this again. If it is still missing, update the lock file.",
        ),
        Manager::GoStandardLibrary => (
            "the Go standard library",
            "Syft finds its version only in a compiled program",
            "Build the program as you release it, and run this again with the program in the directory.",
        ),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    #[test]
    fn paths_are_escaped_and_projects_counted() {
        let mut unlocked = Unlocked {
            manager: Manager::Npm,
            example: "a\n::error::x\u{1b}[2J##[add-mask]/package.json".into(),
            others: 0,
        };
        let line = warning(&unlocked);
        assert!(!line.contains(char::is_control), "{line}");
        assert!(!line.contains("##["), "{line}");
        assert!(
            line.contains("package.json, so `hullmark vulns` cannot"),
            "{line}"
        );
        unlocked.others = 1;
        assert!(warning(&unlocked).contains("package.json and 1 more project, so "));
        unlocked.others = 2;
        assert!(warning(&unlocked).contains("package.json and 2 more projects, so "));
        unlocked.manager = Manager::Electron;
        assert!(warning(&unlocked).contains("package.json and 2 more projects use, so "));
        // `vulns` would not check these in the SBOM either.
        unlocked.manager = Manager::PlatformIo;
        let line = warning(&unlocked);
        assert!(
            line.contains(" and 2 more projects: Syft does not read platformio.ini. Add them "),
            "{line}"
        );
        assert!(
            line.contains(" does not check PlatformIO packages, even if the SBOM lists them, "),
            "{line}"
        );
        unlocked.manager = Manager::GoStandardLibrary;
        let line = warning(&unlocked);
        assert!(
            line.starts_with("the SBOM lacks the Go standard library, which "),
            "{line}"
        );
    }

    #[test]
    fn an_incomplete_search_is_reported() {
        let mut search = Search {
            unlocked: Vec::new(),
            complete: true,
            npm_locks: 0,
            npm_dev_listed: false,
            npm_own: BTreeSet::new(),
        };
        assert!(warnings(&search).is_empty());
        search.complete = false;
        let lines = warnings(&search);
        assert_eq!(lines.len(), 1);
        assert!(lines[0].starts_with("the directory was searched only in part"));
    }
}
