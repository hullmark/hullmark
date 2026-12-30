use super::*;
use crate::purl::Purl;
use crate::sbom::Origin;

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
        let search = find_unlocked(&self.0, &Sbom::default());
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

fn sbom(purls: &[&str]) -> Sbom {
    let component = |purl: &&str| crate::sbom::Component::from_purl(Purl::parse(purl).unwrap());
    Sbom {
        components: purls.iter().map(component).collect(),
        ..Sbom::default()
    }
}

#[test]
fn electron_is_reported_unless_the_sbom_lists_it() {
    const APP: &str = r#"{"dependencies": {"electron-updater": "4"}, "devDependencies": {"electron": "^22.0.0"}}"#;
    let find = |files: &[(&str, &str)], purls: &[&str]| {
        list(find_unlocked(
            &Project::new("electron", files).0,
            &sbom(purls),
        ))
    };
    let electron = |n| [(Manager::Electron, "package.json".to_owned(), n)];
    let app = [("package.json", APP), ("package-lock.json", "{}")];
    assert_eq!(find(&app, &["pkg:npm/electron-updater@4.0.0"]), electron(0));
    assert_eq!(find(&app, &["pkg:npm/electron@22.0.0"]), []);
    let two = [("a/package.json", APP), ("a/yarn.lock", "")];
    assert_eq!(find(&[app, two].concat(), &[]), electron(1));
    let nightly = APP.replace("\"electron\"", "\"electron-nightly\"");
    let nightly = [("package.json", &*nightly), app[1]];
    assert_eq!(find(&nightly, &["pkg:npm/electron@22.0.0"]), electron(0));
    assert_eq!(find(&nightly, &["pkg:npm/electron-nightly@22.0.0"]), []);
    // Syft lists an alias under the name of the package.
    let alias = |name: &str, target: &str| {
        let app = format!(r#"{{"devDependencies": {{"{name}": "{target}"}}}}"#);
        move |purls: &[&str]| find(&[("package.json", &*app), ("yarn.lock", "")], purls)
    };
    let (v22, nightly) = ("pkg:npm/electron@22.0.0", "pkg:npm/electron-nightly@22.0.0");
    let electron_as_nightly = alias("electron", "npm:electron-nightly@22.0.0");
    assert_eq!(electron_as_nightly(&[]), electron(0));
    assert_eq!(electron_as_nightly(&[v22]), electron(0));
    assert_eq!(electron_as_nightly(&[nightly]), []);
    let shell = alias("shell", "npm:electron@^22.0.0");
    assert_eq!(shell(&[]), electron(0));
    assert_eq!(shell(&[v22]), []);
    let fork = alias("electron", "npm:@castlabs/electron-releases@22.0.0");
    assert_eq!(fork(&[]), electron(0));
    assert_eq!(fork(&["pkg:npm/%40castlabs/electron-releases@22.0.0"]), []);
    // The form of Yarn 2 and later, without a name.
    let yarn = alias("electron", "npm:^22.0.0");
    assert_eq!(yarn(&[]), electron(0));
    assert_eq!(yarn(&[v22]), []);
    // A project without a lock file needs that first.
    let npm = [(Manager::Npm, "package.json".to_owned(), 0)];
    assert_eq!(find(&app[..1], &[]), npm);
    let tool = r#"{"name": "electron", "devDependencies": {"electron-builder": "24"}}"#;
    for other in [tool, "{", r#"{"devDependencies": ["electron"]}"#, "[]"] {
        let files = [("package.json", other), ("package-lock.json", "{}")];
        assert_eq!(find(&files, &[]), [], "{other}");
    }
}

#[test]
fn npm_development_dependencies_are_looked_up_in_the_sbom() {
    let listed = |manifest: &str, purls: &[&str]| {
        let files = [("package.json", manifest), ("pnpm-lock.yaml", "")];
        find_unlocked(&Project::new("npm-dev", &files).0, &sbom(purls)).npm_dev_listed
    };
    let two = r#"{"devDependencies": {"@a/b": "1", "c": "1", "own": "workspace:*"}}"#;
    assert!(listed(two, &["pkg:npm/%40a/b@1.0.0", "pkg:npm/c@1.0.0"]));
    assert!(!listed(two, &["pkg:npm/c@1.0.0"]));
    assert!(!listed(NPM, &["pkg:npm/lodash@4.17.20"]));
    let alias = r#"{"devDependencies": {"old": "npm:@a/b@1.0.0"}}"#;
    assert!(listed(alias, &["pkg:npm/%40a/b@1.0.0"]));
    assert!(!listed(alias, &["pkg:npm/old@1.0.0"]));
    assert!(!listed("{", &[]));
}

/// Also those without a lock file of their own, such as `file:` packages.
#[test]
fn own_npm_packages_are_looked_up_in_the_sbom() {
    let root = r#"{"name": "root", "version": "1.0.0", "workspaces": ["packages/*"], "devDependencies": {"vite": "5"}}"#;
    let files = [
        ("package.json", root),
        ("package-lock.json", "{}"),
        (
            "packages/a/package.json",
            r#"{"name": "@ws/A", "version": "1.0.0"}"#,
        ),
        ("packages/b/package.json", r#"{"name": 1}"#),
        ("packages/c/package.json", r#"{"name": "unlisted"}"#),
        ("packages/d/package.json", "{"),
        ("web/libs/ui/package.json", r#"{"name": "ui"}"#),
        (
            "node_modules/vite/package.json",
            r#"{"name": "vite", "version": "5.0.0"}"#,
        ),
        (
            "local/package.json",
            r#"{"name": "local", "version": "1.0.0", "dependencies": {"x": "1"}}"#,
        ),
    ];
    let purls = [
        "pkg:npm/root@1.0.0",
        "pkg:npm/%40ws/A@1.0.0",
        "pkg:npm/vite@5.0.0",
        "pkg:npm/local@1.0.0",
        "pkg:npm/packages/d@1.0.0",
        "pkg:npm/libs/ui@1.0.0",
        "pkg:npm/libs/gone@1.0.0",
        "pkg:pypi/unlisted@1.0.0",
    ];
    let mut sbom = sbom(&purls);
    let search = find_unlocked(&Project::new("npm-own", &files).0, &sbom);
    let own: BTreeSet<String> = search.npm_own.iter().map(Purl::full_name).collect();
    assert_eq!(
        Vec::from_iter(own),
        ["@ws/A", "libs/ui", "local", "packages/d", "root"]
    );
    sbom.mark_npm_packages(&search.npm_own);
    assert!(!sbom.lacks_npm_dependencies());
    sbom.components.retain(|c| c.origin == Origin::NpmPackage);
    assert_eq!(sbom.components.len(), 5);
    assert!(sbom.lacks_npm_dependencies());
    // Packages of other languages say nothing about npm.
    let python = Purl::parse("pkg:pypi/flask@3.0.0").unwrap();
    sbom.components
        .push(crate::sbom::Component::from_purl(python));
    assert!(sbom.lacks_npm_dependencies());
}

/// A test or an example can have the name of a dependency.
#[test]
fn an_npm_package_with_another_version_is_a_dependency() {
    let is_own = |manifest: &str, purl: &str| {
        let project = Project::new("npm-version", &[("test/ini/package.json", manifest)]);
        !find_unlocked(&project.0, &sbom(&[purl])).npm_own.is_empty()
    };
    let ini = r#"{"name": "ini", "version": "0.0.1"}"#;
    assert!(is_own(ini, "pkg:npm/ini@0.0.1"));
    assert!(!is_own(ini, "pkg:npm/ini@4.1.1"));
    let without = r#"{"name": "ini"}"#;
    assert!(!is_own(without, "pkg:npm/ini@4.1.1"));
    // Syft gives no version if the lock file has none, and Yarn its own.
    for purl in [
        "pkg:npm/ini",
        "pkg:npm/ini@0.0.0-use.local",
        "pkg:npm/ini@file:test%2Fini",
    ] {
        assert!(is_own(ini, purl) && is_own(without, purl), "{purl}");
    }
    // The path of the directory, as in a lock file.
    assert!(is_own(ini, "pkg:npm/test/ini@4.1.1"));
}

/// The lock file can be older than the version in `package.json`.
#[test]
fn npm_packages_newer_than_the_lock_file_are_own() {
    let own = |files: &[(&str, &str)], purls: &[&str]| {
        let own = find_unlocked(&Project::new("npm-stale", files).0, &sbom(purls)).npm_own;
        Vec::from_iter(own.iter().map(Purl::to_string))
    };
    let root = r#"{"name": "root", "version": "1.1.0", "workspaces": ["packages/*"]}"#;
    let member = r#"{"name": "@w/a", "version": "1.1.0"}"#;
    let files = [
        ("package.json", root),
        ("package-lock.json", "{}"),
        ("packages/a/package.json", member),
    ];
    // As Syft lists them: a linked package twice.
    let (old_root, old_member) = ("pkg:npm/root@1.0.0", "pkg:npm/%40w/a@1.0.0");
    let link = "pkg:npm/%40w/a";
    let all = [old_root, link, old_member];
    assert_eq!(own(&files, &all), all);
    // Without a link or a lock file beside it, it can be a published one.
    assert_eq!(own(&files, &[old_root, old_member]), [old_root]);
    assert_eq!(own(&files[2..], &[old_member]), [""; 0]);
    // A link alone says nothing: the package can lie elsewhere.
    assert_eq!(own(&files[..2], &all), [old_root]);
}

#[test]
fn the_go_standard_library_is_reported_unless_the_sbom_lists_it() {
    let files = [
        ("go.mod", "module a\n"),
        ("tools/go.mod", "module b\n"),
        ("vendor/c/go.mod", "module c\n"),
    ];
    let project = Project::new("go", &files);
    let find = |purls: &[&str]| list(find_unlocked(&project.0, &sbom(purls)));
    let missing = [(Manager::GoStandardLibrary, "go.mod".to_owned(), 1)];
    let module = "pkg:golang/github.com/pkg/errors@v0.9.1";
    let other = "pkg:golang/example.com/stdlib@v1.0.0";
    for purls in [&[][..], &[module, other], &["pkg:npm/stdlib@1.0.0"]] {
        assert_eq!(find(purls), missing, "{purls:?}");
    }
    for name in ["stdlib", "std"] {
        assert_eq!(find(&[module, &format!("pkg:golang/{name}@1.22.5")]), []);
    }
}

#[test]
fn projects_of_devices_and_games_are_reported() {
    let one = |manager, path: &str, text: &str, reported: bool| {
        let expected: &[_] = if reported { &[(manager, path, 0)] } else { &[] };
        check("device", &[(path, text)], expected);
    };
    let pio = |text: &str, reported| one(Manager::PlatformIo, "fw/platformio.ini", text, reported);
    pio("[env:a]\nlib_deps = a/b@1.0.0\n", true);
    pio("[env:a]\n  platform = espressif32\n", true);
    pio("[platformio]\n; lib_deps = a/b\n", false);
    let native = "[env:native]\nplatform = native ; tests\ntest_framework = unity\n";
    pio(native, false);
    pio(&format!("{native}lib_deps = a/b\n"), true);
    let extra = "[platformio]\nextra_configs = boards.ini\n";
    pio(&format!("{extra}{native}"), true);
    pio(&format!("{native}[env:a]\nplatform = ststm32\n"), true);
    let unity = |path, text, reported| one(Manager::Unity, path, text, reported);
    let json = r#"{"dependencies": {"com.unity.nuget.newtonsoft-json": "2.0.0"}}"#;
    let modules = r#"{"dependencies": {"com.unity.modules.ui": "1.0.0"}}"#;
    unity("game/Packages/manifest.json", json, true);
    unity("game/Packages/manifest.json", modules, false);
    unity("game/manifest.json", json, false);
    let conan = |text, reported| one(Manager::Conan, "conanfile.py", text, reported);
    conan("class A:\n  requires = 'openssl/1.1.1k'\n", true);
    conan("  self.requires('zlib/1.2.11')\n", true);
    conan(
        "  python_requires = 'a/1'\n  self.tool_requires('b/1')\n",
        false,
    );
    conan("# This recipe requires Python 3.\nclass A:\n", false);
    conan("  requires = 'zlib/1.2.11#abc' # pinned\n", true);
    let tested = "  self.requires(self.tested_reference_str)\n";
    let files = [
        ("conanfile.py", "requires = 'a/1'"),
        ("conan.lock", "{}"),
        ("test_package/conanfile.py", tested),
    ];
    check("device", &files, &[]);
}

#[test]
fn an_esp_idf_project_is_reported_once() {
    let manifest = "dependencies:\n  idf: \">=5.0\"\n";
    let lock = "dependencies:\n  idf:\n    version: 5.0.0\nmanifest_hash: abc\n";
    let files = [
        ("dependencies.lock", lock),
        ("components/a/idf_component.yml", "version: 1.0.0\n"),
        ("main/idf_component.yml", manifest),
        ("main/b/idf_component.yml", manifest),
        ("managed_components/c/idf_component.yml", manifest),
    ];
    let main = "main/idf_component.yml";
    check("esp", &files, &[(Manager::EspIdf, main, 0)]);
    check("esp", &files[1..], &[(Manager::EspIdf, main, 1)]);
    check(
        "esp",
        &files[..2],
        &[(Manager::EspIdf, "dependencies.lock", 0)],
    );
    check("esp", &files[1..2], &[]);
    check("esp", &[("dependencies.lock", "a: 1\n")], &[]);
}

#[test]
fn python_files_that_syft_does_not_read_are_reported() {
    let python = |path| [(Manager::Python, path, 0)];
    let pylock = "lock-version = '1.0'\n[[packages]]\nname = 'jinja2'\n";
    let project = "[project]\ndependencies = ['jinja2']\n";
    for name in ["pylock.toml", "pylock.app.toml"] {
        check("py-in", &[(name, pylock)], &python(name));
    }
    check("py-in", &[("pylock.toml", "lock-version = '1.0'\n")], &[]);
    check("py-in", &[("pylock.dev.toml", pylock)], &[]);
    // Once for a project.
    let both = [("pylock.toml", pylock), ("pyproject.toml", project)];
    check("py-in", &both, &python("pylock.toml"));
    let input = ("requirements.in", "jinja2==2.11.2\n");
    check("py-in", &[input], &python("requirements.in"));
    let unpinned = [input, ("requirements.txt", "jinja2\n")];
    check("py-in", &unpinned, &python("requirements.in"));
    check("py-in", &[("requirements.in", "-e .\n")], &[]);
    check("py-in", &[("requirements-dev.in", "pytest\n")], &[]);
    check("py-in", &[("docs/requirements.in", "sphinx\n")], &[]);
    let pinned = "jinja2==2.11.2\n";
    check("py-in", &[input, ("requirements.txt", pinned)], &[]);
    let nested = [
        ("requirements/requirements.in", "jinja2\n"),
        ("requirements/requirements.txt", pinned),
    ];
    check("py-in", &nested, &[]);
    check(
        "py-in",
        &nested[..1],
        &python("requirements/requirements.in"),
    );
}

#[test]
fn nuget_packages_outside_project_files_are_reported() {
    let config = "<packages><package id=\"A\" version=\"1\"/></packages>";
    let reference = "<PackageReference Include=\"A\" />";
    let lock = ("app/packages.lock.json", "{}");
    let old = ("app/packages.config", config);
    let expected = [(Manager::PackagesConfig, "app/packages.config", 0)];
    check("nuget-old", &[old], &expected);
    check("nuget-old", &[old, lock], &[]);
    check("nuget-old", &[("packages.config", "<packages />")], &[]);
    for name in ["Directory.Build.props", "Directory.Build.targets"] {
        let props = (name, reference);
        let missing = [(Manager::NuGet, name, 0)];
        check("nuget-old", &[props], &missing);
        check("nuget-old", &[props, ("app/app.csproj", ""), lock], &[]);
        check("nuget-old", &[(name, "<Project />")], &[]);
        // It applies to every project below.
        let tool = ("tool/tool.fsproj", "");
        let app = ("app/app.csproj", "");
        let missing = [(Manager::NuGet, tool.0, 0)];
        check("nuget-old", &[props, app, lock, tool], &missing);
        check("nuget-old", &[props, tool, lock], &missing);
        // Up to the next one, unless that imports it.
        let nested = format!("tool/{name}");
        let files = |text| [props, app, lock, tool, (nested.as_str(), text)];
        check("nuget-old", &files("<Project />"), &[]);
        let import = "<Project><Import Project=\"$(Above)\" /></Project>";
        check("nuget-old", &files(import), &missing);
        check("nuget-old", &files(reference), &missing);
    }
    // The two files are looked for separately.
    let files = [
        ("Directory.Build.props", reference),
        ("tool/Directory.Build.targets", "<Project />"),
        ("tool/tool.csproj", ""),
    ];
    let missing = [(Manager::NuGet, "tool/tool.csproj", 0)];
    check("nuget-old", &files, &missing);
}

#[test]
fn a_nuget_lock_file_covers_only_its_own_project() {
    let reference = "<PackageReference Include=\"A\" />";
    let app = ("app.csproj", reference);
    let missing = [(Manager::NuGet, "app.csproj", 0)];
    let built = ("bin/Release/net8.0/app.deps.json", "{}");
    check("nuget-own", &[app, built], &[]);
    let tool = ("tool/tool.csproj", "");
    let of_tool = ("tool/bin/Release/net8.0/tool.deps.json", "{}");
    check("nuget-own", &[app, tool, of_tool], &missing);
    check("nuget-own", &[app, tool, of_tool, built], &[]);
    let lock = ("tool/packages.lock.json", "{}");
    check("nuget-own", &[app, lock], &missing);
    let old = (
        "packages.config",
        "<packages><package id=\"A\"/></packages>",
    );
    let missing = [(Manager::PackagesConfig, "packages.config", 0)];
    check("nuget-own", &[old, lock], &missing);
}

#[test]
fn unusual_forms_of_manifests_are_read() {
    let utf16 = "\u{fffd}\u{fffd}<\0p\0a\0c\0k\0a\0g\0e\0s\0/\0>\0";
    for text in [utf16, "<packages>\r\n<package\r\n  id=\"A\" /></packages>"] {
        let expected = [(Manager::PackagesConfig, "packages.config", 0)];
        check("forms", &[("packages.config", text)], &expected);
    }
    let esp = |text: &str, reported: bool| {
        let name = "main/idf_component.yml";
        let expected: &[_] = if reported {
            &[(Manager::EspIdf, name, 0)]
        } else {
            &[]
        };
        check("forms", &[(name, text)], expected);
    };
    esp("\u{feff}dependencies:\n  a/b: 1.0.0\n", true);
    esp("\"dependencies\" :\n  a/b: 1.0.0\n", true);
    esp("{dependencies: {a/b: 1.0.0}}\n", true);
    esp("{version: 1.0.0}\n", false);
    esp("examples:\n  dependencies: x\n# dependencies: y\n", false);
    let large = "#".repeat(usize::try_from(MAX_MANIFEST).unwrap() + 1);
    let expected = [(Manager::EspIdf, "dependencies.lock", 0)];
    check("forms", &[("dependencies.lock", &large)], &expected);
}

#[test]
fn vcpkg_dependencies_are_reported_unless_the_sbom_lists_them() {
    let manifest = r#"{"name": "plugin", "dependencies": ["curl", {"name": "libpng"}]}"#;
    let own = "pkg:vcpkg/plugin@1.0.0";
    let find = |path: &str, text: &str, purls: &[&str]| {
        !find_unlocked(&Project::new("vcpkg", &[(path, text)]).0, &sbom(purls))
            .unlocked
            .is_empty()
    };
    assert!(find("vcpkg.json", manifest, &[own]));
    assert!(find("vcpkg.json", "{", &[]));
    assert!(find(
        "vcpkg.json",
        manifest,
        &[own, "pkg:vcpkg/libpng@1.6.37"]
    ));
    // Another configuration of Syft can list them.
    let all = [own, "pkg:vcpkg/libpng@1.6.37", "pkg:vcpkg/curl@8.0.0"];
    assert!(!find("vcpkg.json", manifest, &all));
    for none in [
        r#"{"name": "plugin"}"#,
        r#"{"dependencies": [{"name": "vcpkg-cmake", "host": true}]}"#,
    ] {
        assert!(!find("vcpkg.json", none, &[]), "{none}");
    }
    // The packages of vcpkg itself, often a submodule.
    for path in ["vcpkg/ports/curl/vcpkg.json", "ports/curl/vcpkg.json"] {
        assert!(!find(path, manifest, &[]), "{path}");
    }
}

#[test]
fn local_dart_packages_are_locked_with_the_app() {
    const PACKAGE: &str = "dependencies:\n  http: ^1.0.0\n";
    let lock = "packages:\n  ui_kit:\n    description:\n      path: \"packages/ui_kit\"\n      relative: true\n    source: path\n  shared:\n    description:\n      path: \"../shared\"\n    source: path\n";
    let app = [
        ("app/pubspec.yaml", PACKAGE),
        ("app/pubspec.lock", lock),
        ("app/packages/ui_kit/pubspec.yaml", PACKAGE),
        ("shared/pubspec.yaml", PACKAGE),
    ];
    check("dart", &app, &[]);
    let other = ("app/packages/other/pubspec.yaml", PACKAGE);
    check(
        "dart",
        &[&app[..], &[other]].concat(),
        &[(Manager::Dart, other.0, 0)],
    );
    // The lock file of another project does not cover it.
    let moved = [app[0], ("lib/pubspec.lock", lock)];
    check("dart", &moved, &[(Manager::Dart, "app/pubspec.yaml", 0)]);
    // A package from Git has a path in its own repository.
    let from_git = lock.replace("source: path", "source: git");
    let from_git = [app[0], ("app/pubspec.lock", &*from_git), app[2]];
    check("dart", &from_git, &[(Manager::Dart, app[2].0, 0)]);
    let outside = lock.replace("packages/ui_kit", "../../app");
    let outside = [app[0], ("pubspec.lock", &*outside)];
    check("dart", &outside, &[(Manager::Dart, "app/pubspec.yaml", 0)]);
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
    let search = find_unlocked(&project.0.join("build"), &Sbom::default());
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
    let limits = |depth, entries| Limits {
        depth,
        entries,
        ..Limits::default()
    };
    let search = find_with(&project.0, &Sbom::default(), &limits(2, 4));
    assert!(search.complete);
    assert_eq!(list(search), all);
    for (depth, entries) in [(1, 4), (2, 3)] {
        let search = find_with(&project.0, &Sbom::default(), &limits(depth, entries));
        assert!(!search.complete);
        assert_eq!(list(search), one);
    }
    let search = find_unlocked(&project.0.join("missing"), &Sbom::default());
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
    let search = find_unlocked(&project.0, &Sbom::default());
    fs::set_permissions(&no, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(search.complete, readable);
    assert_eq!(list(search), expected);
}

#[test]
fn reading_and_paths_have_a_budget() {
    let files = [
        ("Cargo.toml", "[dependencies]\na = '1'\n"),
        ("app/package.json", NPM),
    ];
    let project = Project::new("budget", &files);
    let size: usize = files.iter().map(|(_, text)| text.len()).sum();
    let paths: usize = "app".len() + files.iter().map(|(path, _)| path.len()).sum::<usize>();
    let find = |read: usize, paths: usize| {
        let limits = Limits {
            read: read as u64,
            paths,
            ..Limits::default()
        };
        find_with(&project.0, &Sbom::default(), &limits)
    };
    let cargo = (Manager::Cargo, "Cargo.toml".to_owned(), 0);
    let npm = (Manager::Npm, "app/package.json".to_owned(), 0);
    let search = find(size, paths);
    assert!(search.complete);
    assert_eq!(list(search), [npm, cargo.clone()]);
    // Nothing is said about a manifest that was not read.
    for (read, paths) in [(size - 1, paths), (size, paths - 1)] {
        let search = find(read, paths);
        assert!(!search.complete);
        assert_eq!(list(search), std::slice::from_ref(&cargo));
    }
    // A lock file that was not read: it may cover the build.
    let lock = "a:b:1=runtimeClasspath\n";
    let project = Project::new(
        "budget-lock",
        &[("build.gradle", ""), ("gradle.lockfile", lock)],
    );
    let limits = Limits {
        read: 5,
        ..Limits::default()
    };
    let search = find_with(&project.0, &Sbom::default(), &limits);
    assert!(!search.complete && search.unlocked.is_empty());
}

#[test]
fn too_many_swift_packages_end_the_search() {
    let urls: String = (0..=MAX_SWIFT_NAMES)
        .map(|i| format!("url:\"{i}\"\n"))
        .collect();
    let project = Project::new("swift-names", &[("App.xcodeproj/project.pbxproj", &urls)]);
    let search = find_unlocked(&project.0, &Sbom::default());
    assert!(!search.complete && search.unlocked.is_empty());
}

#[test]
fn an_installed_virtual_environment_covers_python() {
    let project = ("pyproject.toml", "[project]\ndependencies = ['flask']\n");
    let requirements = ("requirements.txt", "flask\n");
    for dir in [".venv", "venv"] {
        let installed = format!("{dir}/lib/python3.13/site-packages/flask-3.0.0.dist-info/RECORD");
        check("venv", &[project, requirements, (&installed, "")], &[]);
        // Not searched itself.
        let vendored = format!("{dir}/lib/package.json");
        check("venv", &[(&vendored, NPM)], &[]);
    }
    let other = ("other/.venv/x", "");
    check(
        "venv",
        &[project, other],
        &[(Manager::Python, "pyproject.toml", 0)],
    );
}

#[test]
fn requirements_without_exact_versions_are_a_manifest() {
    let missing = [(Manager::Python, "requirements.txt", 0)];
    for text in [
        "flask\nrequests>=2.0\n",
        "flask>=1.0 ; python_version == '3.8'\n",
        "# was flask==1.0\nflask>=1.0 # not ==1.0\n",
        "flask==1.*\n",
        "-r base.txt\n",
        "--requirement=requirements/base.txt # x\n",
        "-rbase.txt\n",
        "b>=1,==1.5\n",
        "c==1.0,<2\n",
        "c == 1.0 , < 2\n",
        "g @ https://example.org/g==1.zip\n",
        "foo==$VER\nfoo==${VER}\n",
        "foo==\n",
        "foo==1.0<2\nfoo==1.0 >=2\n",
        "foo==1.0!=2\n",
        "foo (==1.0)\n",
        "foo===1.*\n",
        "foo>=1.0 --config-settings=a==1\n",
    ] {
        check("req", &[("requirements.txt", text)], &missing);
    }
    for text in [
        "",
        "# flask\n-r requirements-base.txt\n-c limits.txt\n--hash=sha256:a==\n",
        "flask\nsix==1.0\n",
        "foo===1.0\n",
        "foo==1!2.0\n",
        "zope.interface[a, b] == 2.0\n",
        "foo==1.0 ; python_version >= '3.8'\n",
        "foo==1.0 \\\n  --hash=sha256:aa \\\n  --hash=sha256:bb\n",
    ] {
        check("req", &[("requirements.txt", text)], &[]);
    }
    let project = ("pyproject.toml", "[project]\ndependencies = ['flask']\n");
    let unpinned = ("requirements.txt", "flask\n");
    // One warning for one project; a lock file covers both files.
    check(
        "req",
        &[project, unpinned],
        &[(Manager::Python, "pyproject.toml", 0)],
    );
    check("req", &[project, unpinned, ("uv.lock", "")], &[]);
    check(
        "req",
        &[unpinned, ("requirements-prod.txt", "flask==1.0")],
        &[],
    );
    let nested = [unpinned, ("a/pyproject.toml", project.1)];
    check("req", &nested, &[(Manager::Python, "requirements.txt", 1)]);
    // Whole words only.
    for name in ["requirements-docker.txt", "device-requirements.txt"] {
        check("req", &[project, (name, "flask==1.0\n")], &[]);
    }
    for name in ["requirements-docs.txt", "test_requirements.txt"] {
        let expected = [(Manager::Python, "pyproject.toml", 0)];
        check("req", &[project, (name, "flask==1.0\n")], &expected);
    }
}

#[test]
fn python_dependencies_in_other_places_count() {
    let missing = [(Manager::Python, "pyproject.toml", 0)];
    for text in [
        "[project]\ndynamic = ['version', 'dependencies']\n",
        "[project.optional-dependencies]\ngui = ['pyqt6']\n",
        "[dependency-groups]\ndev = ['pytest']\n",
        "[tool.poetry.group.dev.dependencies]\npytest = '^8'\n",
        "[tool.poetry.dev-dependencies]\npytest = '^8'\n",
    ] {
        check("py-places", &[("pyproject.toml", text)], &missing);
    }
    for text in [
        "[project]\ndynamic = ['version']\n",
        "[project.optional-dependencies]\ngui = []\n",
        "[dependency-groups]\ndev = []\n",
        "[tool.poetry.group.dev]\noptional = true\n",
    ] {
        check("py-places", &[("pyproject.toml", text)], &[]);
    }
}

#[test]
fn a_gradle_settings_file_starts_a_build_of_its_own() {
    let app = "a:b:1=releaseRuntimeClasspath\n";
    let outer = [("settings.gradle", ""), ("gradle.lockfile", app)];
    let inner = [
        ("mobile/settings.gradle.kts", ""),
        ("mobile/app/build.gradle", ""),
    ];
    let files = [outer[0], outer[1], inner[0], inner[1]];
    let expected = [(Manager::Gradle, "mobile/settings.gradle.kts", 0)];
    check("settings", &files, &expected);
    // The lock file of the inner build does not cover the outer one.
    let lock = ("mobile/app/gradle.lockfile", app);
    let expected = [(Manager::Gradle, "settings.gradle", 0)];
    check("settings", &[outer[0], inner[0], inner[1], lock], &expected);
    check(
        "settings",
        &[outer[0], outer[1], inner[0], inner[1], lock],
        &[],
    );
}

#[test]
fn an_npm_lock_file_is_reported() {
    let has_lock = |files: &[(&str, &str)]| {
        find_unlocked(&Project::new("npm-lock", files).0, &Sbom::default()).npm_locks > 0
    };
    assert!(has_lock(&[
        ("web/package.json", NPM),
        ("web/yarn.lock", "")
    ]));
    assert!(!has_lock(&[("web/package.json", NPM), ("Cargo.lock", "")]));
}

#[cfg(unix)]
#[test]
fn links_to_lock_files_count_if_they_stay_inside() {
    use std::os::unix::fs::symlink;
    let app = "a:b:1=runtimeClasspath\n";
    let files = [
        ("p/package.json", NPM),
        ("g/build.gradle", ""),
        ("locks/npm", ""),
        ("locks/gradle", app),
    ];
    let project = Project::new("lock-links", &files);
    let npm = project.0.join("p/package-lock.json");
    symlink("../locks/npm", &npm).unwrap();
    symlink(
        "../locks/../locks/gradle",
        project.0.join("g/gradle.lockfile"),
    )
    .unwrap();
    assert_eq!(project.search(), []);
    // Outside, absolute, missing, a directory, through another link.
    let outside = Project::new("lock-links-outside", &[("yarn.lock", "")]);
    symlink(&outside.0, project.0.join("away")).unwrap();
    let name = outside.0.file_name().unwrap().to_str().unwrap();
    let expected = [(Manager::Npm, "p/package.json".to_owned(), 0)];
    for target in [
        format!("../../{name}/yarn.lock"),
        outside.0.join("yarn.lock").to_str().unwrap().to_owned(),
        "../locks/none".to_owned(),
        "../locks".to_owned(),
        "../away/yarn.lock".to_owned(),
    ] {
        fs::remove_file(&npm).unwrap();
        symlink(&target, &npm).unwrap();
        assert_eq!(project.search(), expected, "{target}");
    }
}

#[cfg(unix)]
#[test]
fn a_link_does_not_declare_a_pnpm_workspace() {
    let files = [
        ("pnpm-lock.yaml", ""),
        ("a/package.json", NPM),
        ("real.yaml", ""),
    ];
    let project = Project::new("pnpm-link", &files);
    std::os::unix::fs::symlink("real.yaml", project.0.join("pnpm-workspace.yaml")).unwrap();
    assert_eq!(
        project.search(),
        [(Manager::Npm, "a/package.json".to_owned(), 0)]
    );
}

#[test]
fn a_requirements_directory_is_a_manifest() {
    let base = ("requirements/base.txt", "flask==1.0\n");
    let expected = [(Manager::Python, "requirements/base.txt", 0)];
    // Syft does not read files with these names.
    check(
        "req-dir",
        &[base, ("requirements/prod.txt", "-r base.txt\n")],
        &expected,
    );
    check(
        "req-dir",
        &[("requirements/tests.txt", "pytest==8.0\n")],
        &[],
    );
    let read = ("requirements/requirements.txt", "flask==1.0\n");
    check("req-dir", &[base, read], &[]);
}

#[test]
fn local_projects_and_documentation_are_no_requirements() {
    let local = ("requirements.txt", ".\n./libs/x\n../y[all]\n-e .\n");
    check("req-local", &[local], &[]);
    let sphinx = "sphinx\n";
    for path in ["docs/requirements.txt", "tests/requirements/base.txt"] {
        check("req-docs", &[(path, sphinx)], &[]);
    }
    // Syft reads the file, so it still covers a project next to it.
    let project = (
        "docs/pyproject.toml",
        "[project]\ndependencies = ['sphinx']\n",
    );
    check(
        "req-docs",
        &[project, ("docs/requirements.txt", "sphinx==8.0\n")],
        &[],
    );
    let expected = [(Manager::Python, "docs/pyproject.toml", 0)];
    check(
        "req-docs",
        &[project, ("docs/requirements.txt", sphinx)],
        &expected,
    );
}

#[test]
fn a_virtual_environment_without_packages_covers_nothing() {
    let project = ("pyproject.toml", "[project]\ndependencies = ['flask']\n");
    let missing = [(Manager::Python, "pyproject.toml", 0)];
    let site = ".venv/lib/python3.13/site-packages";
    let pip = format!("{site}/pip-24.0.dist-info/RECORD");
    let module = format!("{site}/flask/app.py");
    check("venv-empty", &[project, (".venv/pyvenv.cfg", "")], &missing);
    check(
        "venv-empty",
        &[project, (&pip, ""), (&module, "")],
        &missing,
    );
    let windows = ("venv/Lib/site-packages/flask-3.0.0.dist-info/RECORD", "");
    check("venv-empty", &[project, windows], &[]);
    for (info, expected) in [("flask-3.0.0", &[][..]), ("pip-24.0", &missing)] {
        let info = format!("{site}/{info}.egg-info/PKG-INFO");
        check("venv-empty", &[project, (&info, "")], expected);
    }
}

#[test]
fn looking_into_a_virtual_environment_counts_as_entries() {
    // `.venv` comes before `requirements.txt` in the directory, `venv` after.
    for venv in [".venv", "venv"] {
        let flask = format!("{venv}/lib/python3.13/site-packages/flask-3.0.0.dist-info/RECORD");
        let files = [("requirements.txt", "flask\n"), (flask.as_str(), "")];
        let project = Project::new("venv-limit", &files);
        // Two entries in the root, that of `lib` and that of `site-packages`.
        for entries in 0..=5 {
            let limits = Limits {
                entries,
                ..Limits::default()
            };
            let search = find_with(&project.0, &Sbom::default(), &limits);
            assert_eq!(search.complete, entries >= 4, "{venv} {entries}");
            assert_eq!(list(search), [], "{venv} {entries}");
        }
    }
}

#[test]
fn texts_about_other_requirements_are_not_packages() {
    for (path, text) in [
        (
            "requirements/display.txt",
            "Overview\n========\n\nThe device shall start within 5 seconds.\n",
        ),
        (
            "system-requirements.txt",
            "Windows 10 or later, 4 GB of memory\nmacOS\n",
        ),
        ("requirements/list.txt", "1. Display (main)\n- Buttons\n"),
    ] {
        check("prose", &[(path, text)], &[]);
    }
    let missing = [(Manager::Python, "requirements.txt", 0)];
    for text in [
        "flask\n",
        "uvicorn[standard]\n",
        "flask >= 1.0, < 3 ; python_version > '3.8'\n",
        "flask (>=1.0)\n",
        "flask ~=3.0 \\\n    --hash=sha256:a \\\n    --hash=sha256:b\n",
        "flask --hash=sha256:a\n",
        "flask @ https://example.org/flask.zip\n",
        "git+https://example.org/flask.git@main#egg=flask\n",
        "flask\ndownloads/numpy-1.9.2-cp34-none-win32.whl\n",
        "file:libs/x\nflask\n",
        "\u{feff}flask\n",
        // UTF-16, read as UTF-8.
        "f\0l\0a\0s\0k\0=\0=\x001\0.\x000\0\n\0",
    ] {
        check("prose", &[("requirements.txt", text)], &missing);
    }
    for text in [
        "flask \\\n  ==1.0\n",
        "flask==1.0 \\\r\n  --hash=sha256:a\r\n",
    ] {
        check("prose", &[("requirements.txt", text)], &[]);
    }
}

/// With any limit, a manifest that has a lock file is never reported.
#[test]
fn a_search_cut_short_reports_nothing_false() {
    let lock = "a:b:1=runtimeClasspath\n";
    let nio = "https://example.org/nio";
    let python = "[project]\ndependencies = ['flask']\n";
    let project = Project::new(
        "cut",
        &[
            ("g/settings.gradle", ""),
            ("g/app/x/gradle.lockfile", lock),
            ("n/a.csproj", "<PackageReference"),
            ("n/bin/Release/a.deps.json", ""),
            ("p/pyproject.toml", python),
            ("p/requirements/requirements.txt", "flask==1.0\n"),
            ("r/requirements.txt", "flask\n"),
            ("r/requirements/requirements.txt", "flask==1.0\n"),
            ("s/Package.swift", &format!(".package(url: \"{nio}\")")),
            ("s/z/Package.resolved", &format!("\"{nio}\"")),
            ("w/package.json", NPM),
            ("w/yarn.lock", ""),
        ],
    );
    let find = |limits: &Limits| {
        let search = find_with(&project.0, &Sbom::default(), limits);
        assert_eq!(list(search.clone()), []);
        search.complete
    };
    assert!(find(&Limits::default()));
    let all = |max: usize, limits: fn(usize) -> Limits| {
        assert!(!find(&limits(0)));
        assert!(find(&limits(max)));
        for limit in 0..max {
            find(&limits(limit));
        }
    };
    all(60, |entries| Limits {
        entries,
        ..Limits::default()
    });
    all(600, |paths| Limits {
        paths,
        ..Limits::default()
    });
    all(5, |depth| Limits {
        depth,
        ..Limits::default()
    });
    all(600, |read| Limits {
        read: read as u64,
        ..Limits::default()
    });
}

#[cfg(unix)]
#[test]
fn an_unreadable_directory_does_not_hide_a_gradle_build() {
    use std::os::unix::fs::PermissionsExt;
    let project = Project::new("no-access", &[("build.gradle", ""), ("data/x", "")]);
    let data = project.0.join("data");
    fs::set_permissions(&data, fs::Permissions::from_mode(0o000)).unwrap();
    let search = find_unlocked(&project.0, &Sbom::default());
    fs::set_permissions(&data, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(
        list(search),
        [(Manager::Gradle, "build.gradle".to_owned(), 0)]
    );
}

#[cfg(unix)]
#[test]
fn links_in_a_virtual_environment_are_not_followed() {
    use std::os::unix::fs::symlink;
    let project = ("pyproject.toml", "[project]\ndependencies = ['flask']\n");
    let outside = Project::new("venv-out", &[("site-packages/flask-3.0.0.dist-info/x", "")]);
    let expected = [(Manager::Python, "pyproject.toml".to_owned(), 0)];
    for link in [
        "lib/python3.13",
        "lib/site-packages",
        "lib/a/site-packages",
        "lib",
    ] {
        let inside = Project::new("venv-in", &[project, (".venv/pyvenv.cfg", "")]);
        let link = inside.0.join(".venv").join(link);
        fs::create_dir_all(link.parent().unwrap()).unwrap();
        let target = if link.ends_with("site-packages") {
            outside.0.join("site-packages")
        } else {
            outside.0.clone()
        };
        symlink(target, &link).unwrap();
        assert_eq!(inside.search(), expected, "{link:?}");
    }
}

#[cfg(unix)]
#[test]
fn links_with_very_long_targets_do_not_count() {
    let project = Project::new("long-link", &[("a/package.json", NPM), ("a/real", "")]);
    let link = project.0.join("a/yarn.lock");
    // `../a/` is two components.
    for (repeat, expected) in [(31, 0), (32, 1)] {
        let _ = fs::remove_file(&link);
        let target = format!("{}real", "../a/".repeat(repeat));
        std::os::unix::fs::symlink(target, &link).unwrap();
        assert_eq!(project.search().len(), expected, "{repeat}");
    }
}
