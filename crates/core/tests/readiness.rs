//! Running checks against files in a repository, and the readiness report
//! for the built-in rules.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hullmark_core::RuleSet;
use hullmark_core::readiness::{
    self, CheckResult, FileProblem, ProblemKind, Repo, Status, UnreadFormat,
};
use hullmark_core::rules::{Answers, Check};
use hullmark_core::security_txt::Problem;

/// 2026-12-08T00:00:00Z.
fn now() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(1_796_688_000)
}

const SECURITY_TXT: &str = "Contact: mailto:security@example.com\nExpires: 2027-06-01T00:00:00Z\n";

/// A fresh directory under Cargo's per-target temp directory.
struct TestDir(PathBuf);

// Setup failures in the helpers must fail the test loudly.
#[allow(clippy::unwrap_used)]
impl TestDir {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("core-readiness-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("repo")).unwrap();
        Self(dir)
    }

    fn repo(&self) -> PathBuf {
        self.0.join("repo")
    }

    fn write(&self, name: &str, text: &str) -> &Self {
        let path = self.repo().join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
        self
    }

    #[allow(clippy::unwrap_used)]
    fn run(&self, check: &Check) -> CheckResult {
        Repo::open(&self.repo()).unwrap().run(check, now())
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn exists(paths: &[&str]) -> Check {
    Check::FileExists {
        paths: paths.iter().map(|p| (*p).to_owned()).collect(),
    }
}

/// A case-insensitive `file_contains` check.
fn contains(paths: &[&str], text: &str) -> Check {
    contains_with(paths, text, true, false)
}

fn contains_with(paths: &[&str], text: &str, ignore_case: bool, heading: bool) -> Check {
    Check::FileContains {
        paths: paths.iter().map(|p| (*p).to_owned()).collect(),
        text: text.to_owned(),
        ignore_case,
        heading,
    }
}

fn problem(path: &str, kind: ProblemKind) -> FileProblem {
    FileProblem {
        path: path.to_owned(),
        kind,
    }
}

fn kinds(result: &CheckResult) -> Vec<ProblemKind> {
    result.problems.iter().map(|p| p.kind.clone()).collect()
}

#[test]
fn file_exists_passes_on_the_first_good_file() {
    let dir = TestDir::new();
    let check = exists(&["SECURITY.md", ".github/SECURITY.md"]);
    let missing = dir.run(&check);
    assert_eq!(missing, CheckResult::default());
    dir.write(".github/SECURITY.md", "# Security\n");
    let found = dir.run(&check);
    assert_eq!(found.passed.as_deref(), Some(".github/SECURITY.md"));
    assert!(found.problems.is_empty() && found.warnings.is_empty());
}

#[test]
fn placeholders_mean_a_draft_that_is_not_filled_in() {
    let dir = TestDir::new();
    dir.write("SECURITY.md", "Reply within [REPLACE: number] days.\n");
    let check = exists(&["SECURITY.md", "docs/SECURITY.md"]);
    let result = dir.run(&check);
    assert_eq!(result.passed, None);
    assert_eq!(
        result.problems,
        [problem("SECURITY.md", ProblemKind::Placeholder)]
    );
    // Another candidate that is filled in passes; earlier problems go.
    dir.write("docs/SECURITY.md", "Reply within 5 days.\n");
    let result = dir.run(&check);
    assert_eq!(result.passed.as_deref(), Some("docs/SECURITY.md"));
    assert!(result.problems.is_empty());
}

#[test]
fn file_contains_options() {
    let dir = TestDir::new();
    // Case-sensitive by default.
    dir.write("README.md", "## support period\n");
    let exact = contains_with(&["README.md"], "Support period", false, false);
    assert_eq!(kinds(&dir.run(&exact)), [ProblemKind::TextMissing]);
    dir.write("README.md", "## Support period\n");
    assert!(dir.run(&exact).passed.is_some());
    // `heading`: only in lines that start with `#`.
    let heading = contains_with(&["README.md"], "Support period", true, true);
    dir.write("README.md", "See the support period below.\n");
    assert_eq!(kinds(&dir.run(&heading)), [ProblemKind::TextMissing]);
    dir.write(
        "README.md",
        "Intro\n  ### 2. SUPPORT PERIOD\r\nUntil 2030.\n",
    );
    assert!(dir.run(&heading).passed.is_some());
    dir.write("README.md", "## Support period (until 2030-12)\n");
    assert!(dir.run(&heading).passed.is_some());
    for text in [
        "```npm install```\n\n## Support period\n",
        "````md\n```\n````\n## Support period\n",
        "```\ncode\n```  \n## Support period\n",
    ] {
        dir.write("README.md", text);
        assert!(dir.run(&heading).passed.is_some(), "{text}");
    }
    for text in [
        "```\n~~~\n# Support period\n```\n",
        "````\n```\n# Support period\n````\n",
        "```\n```md\n# Support period\n```\n",
        "## No support period yet\n",
        "```\n# support period\n```\n",
        "~~~md\n## Support period\n~~~\n",
        "## 2.\n",
    ] {
        dir.write("README.md", text);
        assert_eq!(
            kinds(&dir.run(&heading)),
            [ProblemKind::TextMissing],
            "{text}"
        );
    }
    std::fs::remove_file(dir.repo().join("README.md")).unwrap_or_default();

    let check = contains(&["SECURITY.md", "README.md"], "Support period");
    dir.write("SECURITY.md", "# Security\n");
    assert_eq!(kinds(&dir.run(&check)), [ProblemKind::TextMissing]);
    dir.write("README.md", "## Support Period\nUntil 2030-12.\n");
    assert_eq!(dir.run(&check).passed.as_deref(), Some("README.md"));
    dir.write("README.md", "## SUPPORT PERIOD\n");
    assert!(dir.run(&check).passed.is_some());
    // Only ASCII letters are folded: no Unicode case tricks.
    dir.write("README.md", "## Support perıod\n");
    assert!(dir.run(&check).passed.is_none());
}

/// Which lines are headings, as CommonMark has it.
#[test]
fn headings_in_comments_and_indented_code_do_not_count() {
    let dir = TestDir::new();
    let heading = contains_with(&["README.md"], "Support period", true, true);
    for text in [
        "   ## Support period\n",
        "<!-- note -->\n## Support period\n",
        "<!--\nnote\n-->\n## Support period\n",
        "<!--\n```\n-->\n## Support period\n",
        // Text before the marks: not a comment that hides the next line.
        "Text <!--\n## Support period\n-->\n",
        "`<!--` starts a comment\n## Support period\n",
        // Not a fence, a comment or a heading, but code.
        "    ```\n## Support period\n",
        "    <!--\n## Support period\n",
        "```\n<!--\n```\n## Support period\n",
        // A fence in a list item, closed one space further in.
        "1. a\n   ```\n   code\n    ```\n\n## Support period\n",
        "- a\n\t```\n\tcode\n\t```\n\n## Support period\n",
        // A fence that starts next to the list marker.
        "- ```sh\n  code\n  ```\n\n## Support period\n",
        "1. ```sh\n   code\n   ```\n\n## Support period\n",
        "10) - ```\n      code\n      ```\n## Support period\n",
        "-\t~~~\n\tcode\n\t~~~\n## Support period\n",
        // A fence in a list item, closed further to the left.
        "1. a\n\n    ```sh\n    code\n   ```\n\n## Support period\n",
        "- a\n    ```\n    code\n  ```\n## Support period\n",
        // The end of a list item ends what is open in it.
        "- a\n  ```\n  code\n## Support period\n",
        "- <!--\n## Support period\n",
        "-\n## Support period\n",
        // A byte order mark, and what may follow the marks.
        "\u{feff}## Support period\n",
        "\u{feff}<!-- note -->\n## Support period\n",
        "#\tSupport period\n",
        "###### Support period\n",
    ] {
        dir.write("README.md", text);
        assert!(dir.run(&heading).passed.is_some(), "{text}");
    }
    for text in [
        "<!--\n## Support period\n-->\n",
        "<!-- draft\n\n## Support period\n\nUntil 2030.\n-->\n",
        "  <!--\r\n## Support period\r\n-->\r\n",
        "<!--\n## Support period\n",
        "<!--\n--> ## Support period\n",
        "<!-- ## Support period -->\n",
        "    ## Support period\n",
        "\t## Support period\n",
        "  \t## Support period\n",
        "```\n    ```\n## Support period\n```\n",
        "- ```\n  ## Support period\n  ```\n",
        "1. a\n\n   ```\n   ## Support period\n   ```\n",
        "- a\n\n  <!--\n  ## Support period\n  -->\n",
        "-     ```\n\n```\n## Support period\n```\n",
        "\u{feff}```\n## Support period\n```\n",
        "- ## Support period\n",
        "#Support period\n",
        "##2. Support period\n",
        "####### Support period\n",
    ] {
        dir.write("README.md", text);
        assert_eq!(
            kinds(&dir.run(&heading)),
            [ProblemKind::TextMissing],
            "{text}"
        );
    }
}

#[test]
fn empty_files_do_not_count() {
    let dir = TestDir::new();
    let checks = [
        exists(&["SECURITY.md"]),
        contains(&["SECURITY.md"], "Contact:"),
        contains_with(&["SECURITY.md"], "Support period", true, true),
    ];
    for text in ["", " \t\r\n\n", "\u{feff}", "\u{feff}\n\u{a0}\n"] {
        dir.write("SECURITY.md", text);
        for check in &checks {
            assert_eq!(kinds(&dir.run(check)), [ProblemKind::Empty], "{text:?}");
        }
    }
    // Only one problem, not also a list of missing fields.
    dir.write("security.txt", "\n");
    let txt = dir.run(&contains(&["security.txt"], "Contact:"));
    assert_eq!(kinds(&txt), [ProblemKind::Empty]);
    // Another file with content is enough.
    dir.write("docs/SECURITY.md", "x");
    let found = dir.run(&exists(&["SECURITY.md", "docs/SECURITY.md"]));
    assert_eq!(found.passed.as_deref(), Some("docs/SECURITY.md"));
}

#[test]
fn security_txt_must_be_valid() {
    let dir = TestDir::new();
    let check = contains(&[".well-known/security.txt"], "Contact:");
    dir.write(
        ".well-known/security.txt",
        &SECURITY_TXT.replace("Contact", "contact"),
    );
    let ok = dir.run(&check);
    assert_eq!(ok.passed.as_deref(), Some(".well-known/security.txt"));
    assert!(ok.warnings.is_empty());

    dir.write(
        ".well-known/security.txt",
        "Contact: mailto:security@example.com\nExpires: 2026-01-01T00:00:00Z\n",
    );
    let expired = dir.run(&check);
    assert_eq!(
        kinds(&expired),
        [ProblemKind::SecurityTxt(Problem::Expired { line: 2 })]
    );

    dir.write(
        ".well-known/security.txt",
        "Contact: mailto:security@example.com\nExpires: 2030-01-01T00:00:00Z\n",
    );
    let far = dir.run(&check);
    assert!(far.passed.is_some());
    assert_eq!(
        far.warnings,
        [problem(
            ".well-known/security.txt",
            ProblemKind::SecurityTxt(Problem::ExpiresTooFar { line: 2 })
        )]
    );

    let sign = |text: &str| {
        format!(
            "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\n{text}-----BEGIN PGP SIGNATURE-----\n\nabcd\n-----END PGP SIGNATURE-----\n"
        )
    };
    dir.write(".well-known/security.txt", &sign(SECURITY_TXT));
    let signed = dir.run(&check);
    assert!(signed.passed.is_some());
    assert_eq!(
        signed.warnings,
        [problem(
            ".well-known/security.txt",
            ProblemKind::SecurityTxt(Problem::Signed)
        )]
    );
    // The signature does not hide that the file has expired.
    let old = SECURITY_TXT.replace("2027", "2020");
    dir.write(".well-known/security.txt", &sign(&old));
    let expired = dir.run(&check);
    assert_eq!(expired.passed, None);
    assert_eq!(
        kinds(&expired),
        [ProblemKind::SecurityTxt(Problem::Expired { line: 5 })]
    );

    dir.write(".well-known/security.txt", "Contact: [REPLACE: address]\n");
    let draft = dir.run(&check);
    assert!(draft.passed.is_none());
    assert!(kinds(&draft).contains(&ProblemKind::Placeholder));
    assert!(kinds(&draft).contains(&ProblemKind::SecurityTxt(Problem::Missing("Expires"))));

    std::fs::write(
        dir.repo().join(".well-known/security.txt"),
        b"Contact: \xff\n",
    )
    .unwrap_or_default();
    assert!(kinds(&dir.run(&check)).contains(&ProblemKind::NotUtf8));
}

#[test]
fn text_files_in_utf_16_do_not_count() {
    let dir = TestDir::new();
    let texts = [
        "## Support period\n\nUntil [REPLACE: month and year].\n",
        "## Support period\n",
        "",
    ];
    for text in texts {
        let little: Vec<u8> = (text.encode_utf16().flat_map(u16::to_le_bytes)).collect();
        let big: Vec<u8> = (text.encode_utf16().flat_map(u16::to_be_bytes)).collect();
        for (mark, bytes) in [(b"\xFF\xFE", little), (b"\xFE\xFF", big)] {
            for name in ["SECURITY.md", "security.txt"] {
                let bytes = [&mark[..], &bytes].concat();
                std::fs::write(dir.repo().join(name), bytes).unwrap_or_default();
            }
            for check in [
                exists(&["SECURITY.md"]),
                contains_with(&["SECURITY.md"], "Support period", true, true),
                contains(&["security.txt"], "Contact:"),
            ] {
                assert_eq!(kinds(&dir.run(&check)), [ProblemKind::Utf16], "{text}");
            }
        }
    }
}

#[test]
fn problems_of_earlier_files_are_warnings() {
    let dir = TestDir::new();
    let first = ".well-known/security.txt";
    let second = "static/.well-known/security.txt";
    let check = contains(&[first, second], "Contact:");
    dir.write(first, &SECURITY_TXT.replace("2027", "2020"));
    dir.write(second, &SECURITY_TXT.replace("2027", "2030"));
    let result = dir.run(&check);
    assert_eq!(result.passed.as_deref(), Some(second));
    assert_eq!(result.problems, []);
    let txt = ProblemKind::SecurityTxt;
    assert_eq!(
        result.warnings,
        [
            problem(first, txt(Problem::Expired { line: 2 })),
            problem(second, txt(Problem::ExpiresTooFar { line: 2 })),
        ]
    );

    let policy = exists(&["SECURITY.md", ".github/SECURITY.md"]);
    dir.write("SECURITY.md", "Write to [REPLACE: address].\n");
    dir.write(".github/SECURITY.md", "Write to us.\n");
    let result = dir.run(&policy);
    assert_eq!(result.passed.as_deref(), Some(".github/SECURITY.md"));
    assert_eq!(
        result.warnings,
        [problem("SECURITY.md", ProblemKind::Placeholder)]
    );

    // The section may be in either file.
    dir.write("SECURITY.md", "Write to us.\n");
    dir.write("README.md", "## Support period\n");
    let section = contains_with(&["SECURITY.md", "README.md"], "Support period", true, true);
    let result = dir.run(&section);
    assert_eq!(result.passed.as_deref(), Some("README.md"));
    assert_eq!(result.warnings, []);
}

#[test]
fn a_file_with_many_problems_lists_ten() {
    let dir = TestDir::new();
    let first = ".well-known/security.txt";
    let check = contains(&[first, "security.txt"], "Contact:");
    let bad = |line| ProblemKind::SecurityTxt(Problem::InvalidLine { line });
    let ten: Vec<ProblemKind> = (3..13).map(bad).collect();
    for (lines, more) in [(10, None), (11, Some(1)), (32_000, Some(31_990))] {
        dir.write(first, &format!("{SECURITY_TXT}{}", "x\n".repeat(lines)));
        let expected: Vec<ProblemKind> = (ten.iter().cloned())
            .chain(more.map(ProblemKind::More))
            .collect();
        assert_eq!(kinds(&dir.run(&check)), expected, "{lines}");
        // The same as warnings, next to a file that counts.
        dir.write("security.txt", SECURITY_TXT);
        let result = dir.run(&check);
        assert_eq!(result.passed.as_deref(), Some("security.txt"));
        let warnings: Vec<ProblemKind> = result.warnings.into_iter().map(|w| w.kind).collect();
        assert_eq!(warnings, expected, "{lines}");
        std::fs::remove_file(dir.repo().join("security.txt")).unwrap_or_default();
    }
}

#[test]
fn only_regular_files_of_limited_size_count() {
    let dir = TestDir::new();
    std::fs::create_dir_all(dir.repo().join("SECURITY.md")).unwrap_or_default();
    let check = exists(&["SECURITY.md", "README.md"]);
    let big = "a".repeat(usize::try_from(readiness::MAX_CHECKED_FILE_SIZE).unwrap_or(0) + 1);
    dir.write("README.md", &big);
    assert_eq!(
        kinds(&dir.run(&check)),
        [
            ProblemKind::NotRegular,
            ProblemKind::TooLarge(readiness::MAX_CHECKED_FILE_SIZE)
        ]
    );
}

fn sbom(paths: &[&str]) -> Check {
    Check::Sbom {
        paths: paths.iter().map(|p| (*p).to_owned()).collect(),
    }
}

const GOOD_SBOM: &str = r#"{"bomFormat":"CycloneDX","specVersion":"1.6",
"components":[{"type":"library","name":"a","version":"1.0.0"}]}"#;
const NO_COMPONENTS: &str = r#"{"bomFormat":"CycloneDX","specVersion":"1.6","components":[]}"#;
const XML_SBOM: &str =
    "<?xml version=\"1.0\"?>\n<bom xmlns=\"http://cyclonedx.org/schema/bom/1.6\"/>\n";
const TAG_VALUE_SBOM: &str = "# Our SBOM\n\nSPDXVersion: SPDX-2.3\nPackageName: a\n";

#[test]
fn an_sbom_must_be_readable_and_list_a_component() {
    let dir = TestDir::new();
    let check = sbom(&["sbom.json"]);
    assert_eq!(dir.run(&check), CheckResult::default());
    let spdx = r#"{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT",
"packages":[{"SPDXID":"SPDXRef-a","name":"a","versionInfo":"1"}]}"#;
    for good in [GOOD_SBOM, spdx] {
        dir.write("sbom.json", good);
        let result = dir.run(&check);
        assert_eq!(result.passed.as_deref(), Some("sbom.json"), "{good}");
        assert_eq!(result.unchecked, None);
    }
    for (text, kind) in [
        ("", ProblemKind::Empty),
        (" \n", ProblemKind::Empty),
        (NO_COMPONENTS, ProblemKind::NoComponents),
    ] {
        dir.write("sbom.json", text);
        let result = dir.run(&check);
        assert_eq!(result.passed, None);
        assert_eq!(result.problems, [problem("sbom.json", kind)], "{text:?}");
    }
    let truncated = &GOOD_SBOM[..GOOD_SBOM.len() - 4];
    // Prose that mentions the SPDX tag is not an SBOM.
    let prose = "See the file.\nSPDXVersion: SPDX-2.3\n";
    for bad in ["hi\n", "{}", truncated, prose] {
        dir.write("sbom.json", bad);
        let result = dir.run(&check);
        assert_eq!(result.passed, None, "{bad}");
        assert!(
            matches!(&kinds(&result)[..], [ProblemKind::SbomUnusable(_)]),
            "{bad}: {result:?}"
        );
    }
}

#[test]
fn an_sbom_of_only_the_product_is_a_gap() {
    let dir = TestDir::new();
    let check = sbom(&["sbom.json"]);
    let cyclonedx = |components: &str| {
        format!(
            r#"{{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{{"component":
{{"type":"application","name":"app","version":"1","bom-ref":"app"}}}},"components":[{components}]}}"#
        )
    };
    let by_ref = r#"{"type":"application","name":"app","bom-ref":"app"}"#;
    let by_name = r#"{"type":"application","name":"app","version":"1"}"#;
    let spdx = r#"{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT",
"documentDescribes":["SPDXRef-a"],"packages":[{"SPDXID":"SPDXRef-a","name":"a"}]}"#;
    for text in [
        cyclonedx(""),
        cyclonedx(by_ref),
        cyclonedx(by_name),
        spdx.to_owned(),
    ] {
        dir.write("sbom.json", &text);
        assert_eq!(
            kinds(&dir.run(&check)),
            [ProblemKind::NoComponents],
            "{text}"
        );
    }
    dir.write(
        "sbom.json",
        &cyclonedx(&format!(r#"{by_ref},{{"type":"library","name":"lib"}}"#)),
    );
    assert!(dir.run(&check).passed.is_some());
}

/// Syft lists the actions that the workflows of a repository use.
#[test]
fn steps_of_the_build_are_no_components_of_the_product() {
    let dir = TestDir::new();
    let check = sbom(&["sbom.json"]);
    let cyclonedx = |components: &str| {
        format!(r#"{{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{components}]}}"#)
    };
    let syft = r#""properties":[{"name":"syft:package:metadataType","value":"github-actions-use-statement"}]"#;
    let action = format!(
        r#"{{"type":"library","name":"actions/checkout","purl":"pkg:github/actions/checkout@v4",{syft}}}"#
    );
    let local = format!(r#"{{"type":"library","name":"./.github/actions/x",{syft}}}"#);
    let steps = format!("{action},{local}");
    let spdx = r#"{"spdxVersion":"SPDX-2.3","packages":[{"SPDXID":"SPDXRef-a","name":"actions/checkout",
"sourceInfo":"acquired package info from GitHub Actions workflow file or composite action file: /.github/workflows/ci.yml",
"externalRefs":[{"referenceType":"purl","referenceLocator":"pkg:github/actions/checkout@v4"}]}]}"#;
    // Nor is a Dart project with a local package, without their lock file.
    let dart = |name: &str| {
        format!(
            r#"{{"type":"library","name":"{name}","purl":"pkg:pub/{name}@1.0.0","properties":[{{"name":"syft:package:metadataType","value":"dart-pubspec"}}]}}"#
        )
    };
    let dart = cyclonedx(&format!("{},{}", dart("app"), dart("ui_kit"))).replace(
        r#""components""#,
        r#""metadata":{"component":{"type":"file","name":"."}},"components""#,
    );
    let spdx_dart = r#"{"spdxVersion":"SPDX-2.2","documentDescribes":["SPDXRef-DocumentRoot-Directory-app"],
"packages":[{"SPDXID":"SPDXRef-DocumentRoot-Directory-app","name":"app"},{"SPDXID":"SPDXRef-a","name":"ui_kit",
"sourceInfo":"acquired package info from pubspec manifest: /packages/ui_kit/pubspec.yaml",
"externalRefs":[{"referenceType":"purl","referenceLocator":"pkg:pub/ui_kit@1.0.0"}]}]}"#;
    for text in [
        cyclonedx(&steps),
        spdx.to_owned(),
        dart,
        spdx_dart.to_owned(),
    ] {
        dir.write("sbom.json", &text);
        assert_eq!(
            kinds(&dir.run(&check)),
            [ProblemKind::NoComponents],
            "{text}"
        );
    }
    // A library that someone took from GitHub is a component.
    let library = r#"{"type":"library","name":"zlib","purl":"pkg:github/madler/zlib@v1.3.1"}"#;
    for text in [cyclonedx(library), cyclonedx(&format!("{steps},{library}"))] {
        dir.write("sbom.json", &text);
        assert!(dir.run(&check).passed.is_some(), "{text}");
    }
}

#[test]
fn xml_counts_only_with_a_cyclonedx_root_element() {
    let dir = TestDir::new();
    let check = sbom(&["bom.xml"]);
    let ns = "http://cyclonedx.org/schema/bom/1.6";
    let late = format!("<!--{}--><bom xmlns=\"{ns}\"/>", " ".repeat(64 * 1024));
    for bad in [
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<project xmlns=\"http://maven.apache.org/POM/4.0.0\"/>\n".to_owned(),
        format!("<project xmlns=\"http://maven.apache.org/POM/4.0.0\"><!-- {ns} --></project>"),
        format!("<!DOCTYPE html><html><a href=\"{ns}\">x</a></html>"),
        format!("<?xml version=\"1.0\"?><xs:schema targetNamespace=\"{ns}\"/>"),
        format!("<!-- <bom xmlns=\"{ns}\"> --><project/>"),
        format!("<see {ns}"),
        format!("<bom><x xmlns=\"{ns}\"/></bom>"),
        format!("<bomb xmlns=\"{ns}\"/>"),
        "<!-- not closed".to_owned(),
        "<".to_owned(),
        late,
    ] {
        dir.write("bom.xml", &bad);
        assert_eq!(kinds(&dir.run(&check)), [ProblemKind::OtherXml], "{bad}");
    }
    for good in [
        format!("<bom xmlns='{ns}'/>"),
        format!("<!DOCTYPE bom>\n<bom\n  xmlns=\"{ns}\">"),
        format!(
            "\u{feff}<?xml version=\"1.0\"?>\r\n<!-- a > b -->\r\n<c:bom\r\n serialNumber=\"x\" xmlns:c=\"{ns}\"></c:bom>"
        ),
    ] {
        dir.write("bom.xml", &good);
        let result = dir.run(&check);
        assert_eq!(result.unchecked, Some(UnreadFormat::CycloneDxXml), "{good}");
    }
}

#[test]
fn formats_that_are_not_read_count_as_unchecked() {
    let dir = TestDir::new();
    let check = sbom(&["bom.xml", "sbom.spdx", "sbom.json"]);
    dir.write("sbom.spdx", TAG_VALUE_SBOM);
    let result = dir.run(&check);
    assert_eq!(result.passed.as_deref(), Some("sbom.spdx"));
    assert_eq!(result.unchecked, Some(UnreadFormat::SpdxTagValue));
    dir.write("bom.xml", &format!("\u{feff}{XML_SBOM}"));
    dir.write("sbom.json", "hi");
    let result = dir.run(&check);
    assert_eq!(result.passed.as_deref(), Some("bom.xml"));
    assert_eq!(result.unchecked, Some(UnreadFormat::CycloneDxXml));
    assert!(result.problems.is_empty());
    // A file whose content was checked is preferred.
    dir.write("sbom.json", GOOD_SBOM);
    let result = dir.run(&check);
    assert_eq!(result.passed.as_deref(), Some("sbom.json"));
    assert_eq!(result.unchecked, None);
}

const SPDX_3: &str = r#"{"@context":"https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
"@graph":[{"type":"software_Package","name":"a"}]}"#;

#[test]
fn json_sboms_of_other_versions_count_as_unchecked() {
    let dir = TestDir::new();
    let check = sbom(&["sbom.json"]);
    let cyclonedx = |version: &str| GOOD_SBOM.replace("1.6", version);
    for (text, format) in [
        (cyclonedx("1.2"), UnreadFormat::CycloneDxVersion),
        (cyclonedx("1.3"), UnreadFormat::CycloneDxVersion),
        (cyclonedx("1.8"), UnreadFormat::CycloneDxVersion),
        (cyclonedx("2.0"), UnreadFormat::CycloneDxVersion),
        (SPDX_3.to_owned(), UnreadFormat::Spdx3),
        (format!("\u{feff}{SPDX_3}"), UnreadFormat::Spdx3),
        (SPDX_3.replace("https:", "http:"), UnreadFormat::Spdx3),
        (
            SPDX_3
                .replace("\"https:", "[{\"x\":\"https://example.com/\"},\"https:")
                .replace("jsonld\"", "jsonld\"]"),
            UnreadFormat::Spdx3,
        ),
    ] {
        dir.write("sbom.json", &text);
        let result = dir.run(&check);
        assert_eq!(result.passed.as_deref(), Some("sbom.json"), "{text}");
        assert_eq!(result.unchecked, Some(format), "{text}");
        // Cut off, it is a broken file.
        dir.write("sbom.json", &text[..text.len() - 1]);
        assert_eq!(dir.run(&check).passed, None, "{text}");
    }
    for text in [
        cyclonedx("next"),
        cyclonedx("1"),
        cyclonedx("1.3").replace("CycloneDX", "Other"),
        cyclonedx("1.3").replace("\"bomFormat\":\"CycloneDX\",", ""),
        SPDX_3.replace("https://spdx.org/rdf/3.0.1", "https://example.com"),
        SPDX_3.replace("rdf/3.0.1", "licenses"),
        r#"{"name":"https://spdx.org/rdf/3.0.1/spdx-context.jsonld"}"#.to_owned(),
        r#"{"note":{"bomFormat":"CycloneDX","specVersion":"1.3"}}"#.to_owned(),
    ] {
        dir.write("sbom.json", &text);
        let result = dir.run(&check);
        assert!(
            matches!(&kinds(&result)[..], [ProblemKind::SbomUnusable(_)]),
            "{text}: {result:?}"
        );
    }
}

#[test]
fn one_good_sbom_is_enough_else_the_closest_is_reported() {
    let dir = TestDir::new();
    let check = sbom(&["a.json", "b.json", "c.json", "d.json"]);
    dir.write("d.json", "<project/>");
    assert_eq!(kinds(&dir.run(&check)), [ProblemKind::OtherXml]);
    dir.write("a.json", "");
    assert_eq!(kinds(&dir.run(&check)), [ProblemKind::Empty]);
    std::fs::create_dir_all(dir.repo().join("b.json")).unwrap_or_default();
    assert_eq!(
        dir.run(&check).problems,
        [problem("b.json", ProblemKind::NotRegular)]
    );
    dir.write("c.json", "hi");
    assert_eq!(dir.run(&check).problems[0].path, "c.json");
    dir.write("d.json", NO_COMPONENTS);
    assert_eq!(
        dir.run(&check).problems,
        [problem("d.json", ProblemKind::NoComponents)]
    );
    dir.write("d.json", GOOD_SBOM);
    let result = dir.run(&check);
    assert_eq!(result.passed.as_deref(), Some("d.json"));
    assert!(result.problems.is_empty());
}

/// An SBOM with spaces after it, so that it has `size` bytes.
fn padded_sbom(size: u64) -> String {
    let padding = usize::try_from(size).unwrap_or(0) - GOOD_SBOM.len();
    format!("{GOOD_SBOM}{}", " ".repeat(padding))
}

#[test]
fn sboms_have_the_size_limit_of_the_reader() {
    let dir = TestDir::new();
    let paths = ["sbom.json"];
    dir.write(
        "sbom.json",
        &padded_sbom(readiness::MAX_CHECKED_FILE_SIZE + 1),
    );
    assert!(dir.run(&sbom(&paths)).passed.is_some());
    // `file_exists` keeps its limit.
    assert_eq!(
        kinds(&dir.run(&exists(&paths))),
        [ProblemKind::TooLarge(readiness::MAX_CHECKED_FILE_SIZE)]
    );
    let max = readiness::MAX_CHECKED_SBOM_SIZE;
    let file = std::fs::File::create(dir.repo().join("sbom.json"));
    assert!(file.and_then(|f| f.set_len(max + 1)).is_ok());
    assert_eq!(kinds(&dir.run(&sbom(&paths))), [ProblemKind::TooLarge(max)]);
}

#[test]
fn utf_16_has_its_own_reason() {
    let dir = TestDir::new();
    for text in [GOOD_SBOM, XML_SBOM] {
        let bytes: Vec<u8> = format!("\u{feff}{text}")
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        assert!(std::fs::write(dir.repo().join("sbom.json"), bytes).is_ok());
        assert_eq!(kinds(&dir.run(&sbom(&["sbom.json"]))), [ProblemKind::Utf16]);
    }
}

#[test]
fn reader_limits_are_told_apart_from_broken_files() {
    let dir = TestDir::new();
    let nested = "{\"name\":\"a\",\"components\":[".repeat(40);
    dir.write(
        "sbom.json",
        &format!(
            r#"{{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{nested}{}]}}"#,
            "]}".repeat(40)
        ),
    );
    let result = dir.run(&sbom(&["sbom.json"]));
    assert!(
        matches!(&kinds(&result)[..], [ProblemKind::SbomLimit(_)]),
        "{result:?}"
    );
}

#[cfg(unix)]
#[test]
fn sbom_links_are_followed_only_inside_the_repository() {
    use std::os::unix::fs::symlink;
    let dir = TestDir::new();
    std::fs::write(dir.0.join("outside.json"), GOOD_SBOM).unwrap_or_default();
    symlink("../outside.json", dir.repo().join("sbom.json")).unwrap_or_default();
    let check = sbom(&["sbom.json"]);
    assert_eq!(kinds(&dir.run(&check)), [ProblemKind::OutsideRepository]);
    assert_eq!(
        kinds(&dir.run(&sbom(&["../outside.json"]))),
        [ProblemKind::InvalidPath]
    );
    dir.write("build/sbom.json", GOOD_SBOM);
    std::fs::remove_file(dir.repo().join("sbom.json")).unwrap_or_default();
    symlink("build/sbom.json", dir.repo().join("sbom.json")).unwrap_or_default();
    assert!(dir.run(&check).passed.is_some());
}

/// Rule files written for `file_exists` keep their meaning.
#[test]
#[allow(clippy::unwrap_used)]
fn file_exists_does_not_read_an_sbom() {
    let dir = TestDir::new();
    let rules_dir = dir.0.join("rules");
    std::fs::create_dir_all(&rules_dir).unwrap();
    std::fs::copy(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/check/rules/local.toml"),
        rules_dir.join("local.toml"),
    )
    .unwrap();
    let rules = builtin().with_overrides(&rules_dir).unwrap();
    dir.write("release/sbom.cdx.json", "hi\n");
    let repo = Repo::open(&dir.repo()).unwrap();
    let report = readiness::evaluate(&rules, &answers(PAID_EU), &repo, now());
    let met = report.met.iter().find(|i| i.rule.id == "vuln.sbom");
    assert!(met.is_some());
}

#[test]
fn paths_that_are_not_plain_are_refused() {
    let dir = TestDir::new();
    dir.write("SECURITY.md", "ok\n");
    for path in [
        "../repo/SECURITY.md",
        "./SECURITY.md",
        "/etc/passwd",
        "a//b",
        "",
    ] {
        let result = dir.run(&exists(&[path]));
        assert_eq!(kinds(&result), [ProblemKind::InvalidPath], "{path}");
    }
}

#[cfg(unix)]
#[test]
fn links_are_followed_only_inside_the_repository() {
    use std::os::unix::fs::symlink;
    let dir = TestDir::new();
    std::fs::write(dir.0.join("outside.md"), "secret\n").unwrap_or_default();
    std::fs::create_dir_all(dir.0.join("outside")).unwrap_or_default();
    std::fs::write(dir.0.join("outside/SECURITY.md"), "x\n").unwrap_or_default();
    dir.write("docs/policy.md", "Contact: mailto:a@example.com\n");
    let repo = dir.repo();
    symlink("docs/policy.md", repo.join("SECURITY.md")).unwrap_or_default();
    symlink("../outside.md", repo.join("README.md")).unwrap_or_default();
    symlink("../outside", repo.join(".github")).unwrap_or_default();
    symlink("nowhere.md", repo.join("CONTRIBUTING.md")).unwrap_or_default();

    let inside = dir.run(&contains(&["SECURITY.md"], "contact:"));
    assert_eq!(inside.passed.as_deref(), Some("SECURITY.md"));
    let outside = dir.run(&exists(&["README.md", ".github/SECURITY.md"]));
    assert_eq!(
        kinds(&outside),
        [
            ProblemKind::OutsideRepository,
            ProblemKind::OutsideRepository
        ]
    );
    let broken = dir.run(&exists(&["CONTRIBUTING.md"]));
    assert_eq!(kinds(&broken), [ProblemKind::BrokenLink]);

    // A repository reached through a link is resolved first.
    let linked = dir.0.join("linked");
    symlink(&repo, &linked).unwrap_or_default();
    let result = Repo::open(&linked)
        .map(|r| r.run(&exists(&["SECURITY.md"]), now()))
        .unwrap_or_default();
    assert!(result.passed.is_some());
}

/// Rules where `basis` applies only if `gate` is "yes", and the answer
/// "na" to `duty` counts only with `basis` = "yes".
const GATED_RULES: &str = r#"
[[rule]]
id = "gate"
title = "Gate"
summary = "Decides whether basis applies."
kind = "question"
question = "Gate?"
answers = [{ id = "yes", label = "Yes" }, { id = "no", label = "No" }]
severity = "low"
cra_ref = [{ article = 13 }]
source = { url = "https://eur-lex.europa.eu/eli/reg/2024/2847/oj", retrieved = "2026-12-01" }

[[rule]]
id = "basis"
title = "Basis"
summary = "The justification."
kind = "question"
question = "Basis?"
answers = [{ id = "yes", label = "Yes" }, { id = "no", label = "No" }]
applies_if = { all = [{ question = "gate", in = ["yes"] }] }
met_by = ["yes"]
severity = "low"
cra_ref = [{ article = 13 }]
source = { url = "https://eur-lex.europa.eu/eli/reg/2024/2847/oj", retrieved = "2026-12-01" }

[[rule]]
id = "duty"
title = "Duty"
summary = "An obligation."
kind = "question"
question = "Duty?"
answers = [{ id = "yes", label = "Yes" }, { id = "na", label = "Not applicable" }]
met_by = ["yes", "na"]
met_by_requires = { na = { question = "basis", in = ["yes"] } }
severity = "low"
cra_ref = [{ article = 13 }]
source = { url = "https://eur-lex.europa.eu/eli/reg/2024/2847/oj", retrieved = "2026-12-01" }
"#;

#[test]
#[allow(clippy::unwrap_used)]
fn met_by_requires_needs_a_question_that_applies() {
    let dir = TestDir::new();
    let rules_dir = dir.0.join("rules");
    std::fs::create_dir_all(&rules_dir).unwrap();
    std::fs::write(rules_dir.join("gated.toml"), GATED_RULES).unwrap();
    let rules = builtin().with_overrides(&rules_dir).unwrap();
    let repo = Repo::open(&dir.repo()).unwrap();
    let duty_met = |gate: &str| {
        let given = answers(&[("gate", gate), ("basis", "yes"), ("duty", "na")]);
        let report = readiness::evaluate(&rules, &given, &repo, now());
        report.met.iter().any(|i| i.rule.id == "duty")
    };
    assert!(duty_met("yes"));
    // `basis` is answered "yes" but does not apply: the condition fails.
    assert!(!duty_met("no"));
}

#[test]
fn the_repository_must_be_a_directory() {
    let dir = TestDir::new();
    dir.write("file", "x");
    for path in [dir.repo().join("missing"), dir.repo().join("file")] {
        let err = Repo::open(&path).map(|_| ()).unwrap_err();
        assert!(matches!(err, hullmark_core::Error::RepoDir { .. }), "{err}");
    }
}

#[allow(clippy::unwrap_used)] // Test helper: the built-in rules must load.
fn builtin() -> RuleSet {
    RuleSet::builtin().unwrap()
}

/// A paid product made available in the EU by its manufacturer.
const PAID_EU: &[(&str, &str)] = &[
    ("scope.digital-element", "yes"),
    ("scope.data-connection", "yes"),
    ("scope.eu-market", "yes"),
    ("scope.commercial-activity", "paid"),
    ("scope.web-only", "no"),
    ("scope.sector-exclusion", "none"),
    ("scope.other-exclusions", "none"),
    ("scope.manufacturer-role", "manufacturer"),
    ("scope.placed-before-2027", "new-versions"),
];

fn answers(pairs: &[(&str, &str)]) -> Answers {
    pairs
        .iter()
        .map(|(q, a)| ((*q).to_owned(), (*a).to_owned()))
        .collect()
}

#[test]
#[allow(clippy::unwrap_used)]
fn report_scores_the_builtin_rules() {
    let rules = builtin();
    let dir = TestDir::new();
    dir.write(
        "SECURITY.md",
        "# Security\n\n## Support period\n\nUntil 2031-12.\n",
    );
    let repo = Repo::open(&dir.repo()).unwrap();

    // Nothing answered: every obligation may apply, none is scored yet.
    let empty = readiness::evaluate(&rules, &Answers::new(), &repo, now());
    assert_eq!((empty.met_count(), empty.applicable_count()), (0, 0));
    assert_eq!(empty.unknown.len(), 30);
    assert_eq!(empty.percent(), 0);
    assert_eq!(empty.context.len(), 15);

    let more = [
        ("vuln.testing", "yes"),
        ("annex1.secure-by-default", "not-applicable"),
        ("docs.declaration-of-conformity", "planned"),
    ];
    let mut given = answers(&[PAID_EU, &more].concat());
    let report = readiness::evaluate(&rules, &given, &repo, now());
    assert_eq!(report.applicable_count(), 30);
    assert!(report.unknown.is_empty());
    let met: Vec<&str> = report.met.iter().map(|i| i.rule.id.as_str()).collect();
    assert_eq!(
        met,
        ["support.period-declared", "vuln.cvd-policy", "vuln.testing"]
    );
    assert_eq!(report.percent(), 10);
    // High severity first, then by id.
    let severities: Vec<_> = report.gaps.iter().map(|i| i.rule.severity).collect();
    let mut sorted = severities.clone();
    sorted.sort_by(|a, b| b.cmp(a));
    assert_eq!(severities, sorted);
    let status = |id: &str| {
        report
            .gaps
            .iter()
            .find(|i| i.rule.id == id)
            .map(|i| i.status.clone())
    };
    assert_eq!(
        status("docs.declaration-of-conformity"),
        Some(Status::GapAnswer("planned".to_owned()))
    );
    assert_eq!(status("vuln.remediation"), Some(Status::NotAnswered));
    // "Not applicable" without a documented risk assessment is a gap.
    assert_eq!(
        status("annex1.secure-by-default"),
        Some(Status::GapRequires {
            answer: "not-applicable".to_owned(),
            question: "risk.assessment-documented".to_owned()
        })
    );
    let mut with_assessment = given.clone();
    for answer in ["no", "partial", "yes"] {
        with_assessment.insert("risk.assessment-documented".to_owned(), answer.to_owned());
        let r = readiness::evaluate(&rules, &with_assessment, &repo, now());
        let met = r
            .met
            .iter()
            .any(|i| i.rule.id == "annex1.secure-by-default");
        assert_eq!(met, answer == "yes", "{answer}");
    }
    assert_eq!(
        status("vuln.sbom"),
        Some(Status::GapCheck(CheckResult::default()))
    );

    // Out of scope: nothing applies, and the score is not lowered.
    given.insert("scope.web-only".to_owned(), "yes".to_owned());
    let saas = readiness::evaluate(&rules, &given, &repo, now());
    assert_eq!(saas.applicable_count(), 0);
    assert_eq!(saas.not_applicable, 30);
    assert_eq!(saas.percent(), 100);
}

/// Every built-in question with "Not applicable": a gap that names the
/// risk assessment unless that question is answered "yes".
#[test]
#[allow(clippy::unwrap_used)]
fn not_applicable_without_a_risk_assessment_is_a_gap() {
    let dir = TestDir::new();
    let repo = Repo::open(&dir.repo()).unwrap();
    let rules = builtin();
    let ids: Vec<&str> = rules
        .rules()
        .iter()
        .filter(|r| r.answers.iter().any(|a| a.id == "not-applicable"))
        .map(|r| r.id.as_str())
        .collect();
    assert_eq!(ids.len(), 6, "{ids:?}");
    let mut given = answers(PAID_EU);
    for id in &ids {
        given.insert((*id).to_owned(), "not-applicable".to_owned());
    }
    for assessment in [None, Some("no"), Some("partial"), Some("yes")] {
        given.remove("risk.assessment-documented");
        if let Some(answer) = assessment {
            given.insert("risk.assessment-documented".to_owned(), answer.to_owned());
        }
        let report = readiness::evaluate(&rules, &given, &repo, now());
        for id in &ids {
            let met = report.met.iter().any(|i| i.rule.id == *id);
            assert_eq!(met, assessment == Some("yes"), "{id} {assessment:?}");
            let gap = report.gaps.iter().find(|i| i.rule.id == *id);
            let expected = (!met).then(|| Status::GapRequires {
                answer: "not-applicable".to_owned(),
                question: "risk.assessment-documented".to_owned(),
            });
            assert_eq!(gap.map(|i| i.status.clone()), expected, "{id}");
        }
    }
}

/// Notes are given for the answers of questions that apply or may apply.
#[test]
#[allow(clippy::unwrap_used)]
fn notes_of_the_given_answers() {
    let dir = TestDir::new();
    let repo = Repo::open(&dir.repo()).unwrap();
    let rules = builtin();
    let noted = |given: &Answers| -> Vec<(String, String)> {
        readiness::evaluate(&rules, given, &repo, now())
            .notes
            .iter()
            .map(|n| (n.rule.id.clone(), n.note.to_owned()))
            .collect()
    };
    let mut given = answers(PAID_EU);
    assert_eq!(noted(&given), []);
    let role = "scope.manufacturer-role";
    for (answer, article) in [("importer", "Article 19"), ("distributor", "Article 20")] {
        given.insert(role.to_owned(), answer.to_owned());
        let notes = noted(&given);
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert_eq!(notes[0].0, role);
        assert!(notes[0].1.contains(article), "{notes:?}");
    }
    // An open scope question: the role may matter, and no scored rule
    // applies, so the note is needed here too.
    given.remove("scope.eu-market");
    assert_eq!(noted(&given).len(), 1);
    given.insert("scope.eu-market".to_owned(), "no".to_owned());
    assert_eq!(noted(&given), []);

    let mut given = answers(PAID_EU);
    for (question, article) in [
        ("category.important-class-i", "Article 32(2)"),
        ("category.important-class-ii", "Article 32(3)"),
        ("category.critical", "Article 32(4)"),
    ] {
        given.insert(question.to_owned(), "yes".to_owned());
        let notes = noted(&given);
        let note = notes.iter().find(|(id, _)| id == question);
        assert!(note.is_some_and(|(_, n)| n.contains(article)), "{notes:?}");
        assert!(note.is_some_and(|(_, n)| n.contains("Article 32(5)")));
    }
    assert_eq!(noted(&given).len(), 3);
}
