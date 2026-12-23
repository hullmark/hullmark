//! Warnings about dependencies that an SBOM from Syft does not include.

use std::path::Path;

use hullmark_core::escape_for_log_line;
use hullmark_core::manifests::{MAX_DEPTH, MAX_ENTRIES, Manager, Search, Unlocked, find_unlocked};
use hullmark_core::sbom::{Ecosystem, Sbom};

/// Syft's setting for npm development dependencies (Syft 1.57).
const NPM_DEV_ENV: &str = "SYFT_JAVASCRIPT_INCLUDE_DEV_DEPENDENCIES";

/// Prints what `sbom`, which Syft made for `dir`, leaves out: warnings
/// about projects without a lock file, also with `quiet`, because the
/// vulnerability check says nothing about their dependencies, and a note
/// about npm development dependencies.
pub fn report(dir: &Path, sbom: &Sbom, quiet: bool) {
    for line in warnings(dir, &find_unlocked(dir)) {
        eprintln!("{line}");
    }
    // Whoever has set the variable, to any value, knows about it.
    let decided = std::env::var_os(NPM_DEV_ENV).is_some_and(|v| !v.is_empty());
    if !quiet && !decided && (sbom.components.iter()).any(|c| c.ecosystem == Ecosystem::Npm) {
        eprintln!(
            "note: Syft leaves out npm development dependencies (devDependencies) by default; if your bundler ships any of them, set {NPM_DEV_ENV}=true to include them"
        );
    }
}

fn warnings(dir: &Path, search: &Search) -> Vec<String> {
    let mut lines: Vec<String> = search.unlocked.iter().map(warning).collect();
    if !search.complete {
        lines.push(format!(
            "warning: {} was searched only in part for projects without a lock file (a directory cannot be read, or there are more than {MAX_ENTRIES} entries or {MAX_DEPTH} levels); the SBOM may lack dependencies of other projects",
            escape_for_log_line(&dir.display().to_string())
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
    format!(
        "warning: the SBOM does not include the {name} dependencies of {}{more}: {reason}. Vulnerabilities in them are not found. {fix}",
        escape_for_log_line(&unlocked.example.display().to_string())
    )
}

/// The name of the package manager, why Syft finds nothing, and what to do.
fn explain(manager: Manager) -> (&'static str, &'static str, &'static str) {
    match manager {
        Manager::Gradle => (
            "Gradle",
            "Syft reads them only from gradle.lockfile, and there is none that lists the libraries of the app",
            "Turn on dependency locking (https://docs.gradle.org/current/userguide/dependency_locking.html), or create the SBOM with the CycloneDX Gradle plugin (https://github.com/CycloneDX/cyclonedx-gradle-plugin) and pass that file to `hullmark vulns`.",
        ),
        Manager::CocoaPods => (
            "CocoaPods",
            "Syft reads them from Podfile.lock, which is missing",
            "Run `pod install` to create it.",
        ),
        Manager::Swift => (
            "Swift package",
            "Syft reads them from Package.resolved, and there is none that lists all of them",
            "Resolve the packages in Xcode or with `swift package resolve` to create it.",
        ),
        Manager::Dart => (
            "Dart",
            "Syft reads them from pubspec.lock, which is missing",
            "Run `dart pub get` or `flutter pub get` to create it. If it lies above the scanned directory, scan that directory instead.",
        ),
        Manager::Npm => (
            "npm",
            "Syft reads them from package-lock.json, yarn.lock, pnpm-lock.yaml or bun.lock, and there is none",
            "Install the packages with your package manager to create it. If it lies above the scanned directory, scan that directory instead.",
        ),
        Manager::NuGet => (
            "NuGet",
            "Syft reads them from packages.lock.json, which is missing",
            "Set `RestorePackagesWithLockFile` to `true` in the project file and run `dotnet restore` to create it.",
        ),
        Manager::Python => (
            "Python",
            "Syft reads them from uv.lock, poetry.lock, pdm.lock, Pipfile.lock or requirements.txt with exact versions, and there is none",
            "Create one with your package manager. If it lies above the scanned directory, scan that directory instead.",
        ),
        Manager::Composer => (
            "Composer",
            "Syft reads them from composer.lock, which is missing",
            "Run `composer update` to create it.",
        ),
        Manager::Bundler => (
            "Bundler",
            "Syft reads them from Gemfile.lock, which is missing",
            "Run `bundle lock` to create it.",
        ),
        Manager::Cargo => (
            "Cargo",
            "Syft reads them from Cargo.lock, which is missing",
            "Run `cargo generate-lockfile` to create it. If it lies above the scanned directory, scan that directory instead.",
        ),
    }
}

#[cfg(test)]
mod tests {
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
        assert!(line.contains("package.json: Syft reads"), "{line}");
        unlocked.others = 1;
        assert!(warning(&unlocked).contains("package.json and 1 more project: "));
        unlocked.others = 2;
        assert!(warning(&unlocked).contains("package.json and 2 more projects: "));
    }

    #[test]
    fn an_incomplete_search_is_reported() {
        let mut search = Search {
            unlocked: Vec::new(),
            complete: true,
        };
        assert!(warnings(Path::new("app"), &search).is_empty());
        search.complete = false;
        let lines = warnings(Path::new("app"), &search);
        assert_eq!(lines.len(), 1);
        assert!(lines[0].starts_with("warning: app was searched only in part"));
    }
}
