use super::*;

/// A directory with the given files, removed on drop.
struct Project(PathBuf);

impl Project {
    fn new(tag: &str, files: &[(&str, &str)]) -> Self {
        let dir =
            std::env::temp_dir().join(format!("hullmark-manifests-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let project = Self(dir);
        for (path, text) in files {
            let path = project.0.join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        }
        project
    }

    /// The manifests reported, as `(manager, example, others)`.
    fn search(&self) -> Vec<(Manager, String, usize)> {
        let search = find_unlocked(&self.0);
        assert!(search.complete);
        list(search)
    }
}

impl Drop for Project {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn list(search: Search) -> Vec<(Manager, String, usize)> {
    (search.unlocked.into_iter())
        .map(|u| {
            let example = u.example.to_string_lossy().replace('\\', "/");
            (u.manager, example, u.others)
        })
        .collect()
}

#[track_caller]
fn check(tag: &str, files: &[(&str, &str)], expected: &[(Manager, &str, usize)]) {
    let expected: Vec<_> = (expected.iter())
        .map(|(m, p, n)| (*m, (*p).to_owned(), *n))
        .collect();
    assert_eq!(Project::new(tag, files).search(), expected, "{files:?}");
}

const NPM: &str = r#"{"dependencies": {"lodash": "4.17.20"}}"#;

#[test]
fn every_manager_needs_its_lock_file() {
    let cases = [
        (Manager::CocoaPods, "Podfile", "pod 'A'", "Podfile.lock"),
        (
            Manager::Dart,
            "pubspec.yaml",
            "dependencies:\n  http: ^1.0.0\n",
            "pubspec.lock",
        ),
        (Manager::Npm, "package.json", NPM, "yarn.lock"),
        (
            Manager::Npm,
            "package.json",
            r#"{"devDependencies": {"a": "1"}}"#,
            "bun.lock",
        ),
        (
            Manager::NuGet,
            "app.csproj",
            "<PackageReference Include=\"A\" />",
            "packages.lock.json",
        ),
        (
            Manager::Python,
            "pyproject.toml",
            "[project]\ndependencies = ['flask']\n",
            "uv.lock",
        ),
        (
            Manager::Python,
            "Pipfile",
            "[packages]\nflask = '*'\n",
            "Pipfile.lock",
        ),
        (
            Manager::Composer,
            "composer.json",
            r#"{"require": {"a/b": "1"}}"#,
            "composer.lock",
        ),
        (
            Manager::Bundler,
            "Gemfile",
            "source 'x'\n  gem 'rails'\n",
            "Gemfile.lock",
        ),
        (
            Manager::Cargo,
            "Cargo.toml",
            "[target.'cfg(unix)'.dependencies]\na = '1'\n",
            "Cargo.lock",
        ),
    ];
    for (manager, manifest, text, lock) in cases {
        check("each", &[(manifest, text)], &[(manager, manifest, 0)]);
        check("each", &[(manifest, text), (lock, "")], &[]);
        // A lock file of an unrelated project does not count.
        let other = format!("other/{lock}");
        if manager != Manager::NuGet {
            check(
                "each",
                &[(manifest, text), (&other, "")],
                &[(manager, manifest, 0)],
            );
        }
    }
    // Written by the npm and Bun releases that Syft does not read.
    let files = [
        ("package.json", NPM),
        ("npm-shrinkwrap.json", "{}"),
        ("bun.lockb", ""),
    ];
    check("each", &files, &[(Manager::Npm, "package.json", 0)]);
    // The build output of a .NET project lists its packages.
    let files = [
        ("a.csproj", "<PackageReference"),
        ("bin/Release/a.deps.json", "{}"),
    ];
    check("each", &files, &[]);
}

#[test]
fn manifests_without_dependencies_are_fine() {
    let files = [
        ("package.json", r#"{"type": "module", "dependencies": {}}"#),
        (
            "composer.json",
            r#"{"require": {"php": ">=8", "ext-json": "*"}}"#,
        ),
        (
            "pyproject.toml",
            "[project]\ndependencies = []\n[tool.black]\nline-length = 9\n",
        ),
        (
            "poetry/pyproject.toml",
            "[tool.poetry.dependencies]\npython = '^3.9'\n",
        ),
        (
            "Cargo.toml",
            "[dependencies]\nlocal = { path = '../local' }\n",
        ),
        ("pubspec.yaml", "name: a\n"),
        ("app.csproj", "<Project />"),
        ("Gemfile", "source 'https://rubygems.org'\n"),
        ("Package.swift", ".package(path: \"../Core\")"),
        ("App.xcodeproj/project.pbxproj", "// !$*UTF8*$!\n{}"),
    ];
    check("none", &files, &[]);
    // When in doubt, say so.
    check(
        "none",
        &[("package.json", "{")],
        &[(Manager::Npm, "package.json", 0)],
    );
}

#[test]
fn workspace_members_share_the_lock_file_of_the_root() {
    let member = ("packages/a/package.json", NPM);
    let missing = [(Manager::Npm, "packages/a/package.json", 0)];
    let root = ("package.json", r#"{"workspaces": ["packages/*"]}"#);
    check("ws", &[root, ("yarn.lock", ""), member], &[]);
    let pnpm = [("pnpm-workspace.yaml", ""), ("pnpm-lock.yaml", ""), member];
    check("ws", &pnpm, &[]);
    // The lock file of a root that is not a workspace lists only its own.
    check(
        "ws",
        &[("package.json", "{}"), ("yarn.lock", ""), member],
        &missing,
    );
    check("ws", &[root, member], &missing);
    let cargo = [
        ("Cargo.toml", "[workspace]\nmembers = ['a']\n"),
        ("Cargo.lock", ""),
        ("a/Cargo.toml", "[dependencies]\nb = '1'\n"),
    ];
    check("ws", &cargo, &[]);
}

#[test]
fn a_gradle_build_needs_one_lock_file_with_app_dependencies() {
    let build = [
        ("settings.gradle.kts", ""),
        ("app/build.gradle.kts", ""),
        ("lib/build.gradle", ""),
    ];
    let with = |lock: &'static str, text: &'static str| {
        let mut files = build.to_vec();
        files.push((lock, text));
        files
    };
    let missing = [(Manager::Gradle, "settings.gradle.kts", 0)];
    check("gradle", &build, &missing);
    let app = "# comment=releaseRuntimeClasspath\na:b:1=debugRuntimeClasspath,releaseRuntimeClasspath\nempty=\n";
    check("gradle", &with("app/gradle.lockfile", app), &[]);
    for lock in [
        "",
        "empty=releaseRuntimeClasspath\n",
        "a:b:1=testRuntimeClasspath,debugUnitTestRuntimeClasspath\n",
        "a:b:1=annotationProcessor,kotlinCompilerClasspath\nempty=runtimeClasspath\n",
        "# a:b:1=runtimeClasspath\n",
    ] {
        check("gradle", &with("app/gradle.lockfile", lock), &missing);
    }
    // Not read by Syft, or not the app.
    for path in ["buildscript-gradle.lockfile", "buildSrc/gradle.lockfile"] {
        check("gradle", &with(path, app), &missing);
    }
    // `app-x` and `app.y` sort next to `app` but do not lie below it.
    let siblings = [
        ("app/build.gradle", ""),
        ("app-x/gradle.lockfile", app),
        ("app.y/a", ""),
    ];
    check(
        "gradle",
        &siblings,
        &[(Manager::Gradle, "app/build.gradle", 0)],
    );
    let siblings = [
        ("app/build.gradle", ""),
        ("app-x/a", ""),
        ("app/z/gradle.lockfile", app),
        ("app-x/gradle.lockfile", app),
    ];
    check("gradle", &siblings, &[]);
    // Separate builds are counted separately.
    let two = [
        ("a/build.gradle", ""),
        ("b/build.gradle", ""),
        ("b/x/build.gradle", ""),
    ];
    check("gradle", &two, &[(Manager::Gradle, "a/build.gradle", 1)]);
    // `latest` is a product flavor, not a test.
    assert!(locks_app_dependencies(
        "a:b:1=latestReleaseRuntimeClasspath"
    ));
    assert!(locks_app_dependencies("a:b:1=iosArm64CompileKlibraries"));
}

#[test]
fn swift_packages_may_be_pinned_in_the_xcode_project() {
    let nio = r#"dependencies: [.package(name: "x",
        url: "https://github.com/apple/swift-nio.git", from: "2.0.0")]
        // .package(url: "https://example.org/old", from: "1.0.0")
        .binaryTarget(name: "b", url: "https://example.org/b.zip")"#;
    let xcode = r#"repositoryURL = "https://github.com/apple/Swift-NIO/";"#;
    let resolved = "App/App.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved";
    let v1 = r#"{"pins": [{"repositoryURL": "https:\/\/github.com\/apple\/swift-nio.git"}]}"#;
    let v2 = r#"{"pins": [{"identity": "swift-nio"}]}"#;
    let project = "App/App.xcodeproj/project.pbxproj";
    let files = [("Core/Package.swift", nio), (project, xcode)];
    check(
        "swift",
        &files,
        &[(Manager::Swift, "Core/Package.swift", 1)],
    );
    for pins in [v1, v2] {
        check("swift", &[files[0], files[1], (resolved, pins)], &[]);
    }
    let other = r#"{"pins": [{"identity": "swift-log"}]}"#;
    let expected = [(Manager::Swift, "Core/Package.swift", 1)];
    check("swift", &[files[0], files[1], (resolved, other)], &expected);
}

#[test]
fn requirements_count_only_with_exact_versions() {
    let project = ("pyproject.toml", "[project]\ndependencies = ['flask']\n");
    let missing = [(Manager::Python, "pyproject.toml", 0)];
    check("py", &[project, ("requirements.txt", "flask==1.0\n")], &[]);
    check(
        "py",
        &[project, ("requirements/base.txt", "flask==1.0\n")],
        &missing,
    );
    check(
        "py",
        &[project, ("requirements/requirements.txt", "flask==1.0\n")],
        &[],
    );
    check(
        "py",
        &[project, ("requirements.txt", "flask>=1.0\n")],
        &missing,
    );
    check(
        "py",
        &[project, ("requirements-dev.txt", "flask==1.0\n")],
        &missing,
    );
}

#[test]
fn installed_packages_and_build_output_are_skipped() {
    for dir in [
        "node_modules/a",
        ".git",
        "target",
        "build",
        "Pods/x",
        "vendor/a/b",
    ] {
        let path = format!("{dir}/package.json");
        check("skip", &[(&path, NPM)], &[]);
    }
    // The searched directory itself may have such a name.
    let project = Project::new("skip-root", &[("build/package.json", NPM)]);
    let search = find_unlocked(&project.0.join("build"));
    assert_eq!(list(search), [(Manager::Npm, "package.json".to_owned(), 0)]);
}

#[test]
fn a_search_that_hits_a_limit_is_incomplete() {
    let project = Project::new(
        "limits",
        &[("a/b/package.json", NPM), ("package.json", NPM)],
    );
    let all = [(Manager::Npm, "package.json".to_owned(), 1)];
    let one = [(Manager::Npm, "package.json".to_owned(), 0)];
    // Four entries on three levels: `a`, `a/b` and the two files.
    let search = find_with(&project.0, 2, 4);
    assert!(search.complete);
    assert_eq!(list(search), all);
    for (depth, entries) in [(1, 4), (2, 3)] {
        let search = find_with(&project.0, depth, entries);
        assert!(!search.complete);
        assert_eq!(list(search), one);
    }
    let search = find_unlocked(&project.0.join("missing"));
    assert!(!search.complete && search.unlocked.is_empty());
}

#[cfg(unix)]
#[test]
fn links_are_not_followed_and_unreadable_directories_do_not_fail() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let project = Project::new("links", &[("real/package.json", NPM), ("no/x", "")]);
    symlink("..", project.0.join("real/loop")).unwrap();
    symlink("real", project.0.join("link")).unwrap();
    symlink("/dev/zero", project.0.join("Podfile")).unwrap();
    let expected = [(Manager::Npm, "real/package.json".to_owned(), 0)];
    assert_eq!(project.search(), expected);
    let no = project.0.join("no");
    fs::set_permissions(&no, fs::Permissions::from_mode(0o000)).unwrap();
    // Root can read it anyway.
    let readable = fs::read_dir(&no).is_ok();
    let search = find_unlocked(&project.0);
    fs::set_permissions(&no, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(search.complete, readable);
    assert_eq!(list(search), expected);
}
