//! Property tests for package URL parsing and normalisation.

use hullmark_core::Purl;
use hullmark_core::purl::MAX_PURL_LEN;
use proptest::prelude::*;

/// Strings that look roughly like package URLs, to reach deeper parser paths,
/// including inputs around the length limit.
fn purl_like() -> impl Strategy<Value = String> {
    prop_oneof![
        any::<String>(),
        "[pP][kK][gG]:[a-zA-Z0-9/@?#&=%.:_~+ -]{0,64}",
        "pkg:[a-z]{1,8}/[^\\p{Cc}]{0,32}",
        "pkg:generic/[a-z \u{e9}]{1360,1370}",
        "pkg:generic/[a-z]{4070,4100}",
    ]
}

/// Text without the characters `Purl` rejects (control, format,
/// separator, default-ignorable and blank-looking characters); `/` excluded
/// when `slash` is false.
fn text(slash: bool) -> BoxedStrategy<String> {
    if slash {
        "[^\\p{Cc}\\p{Cf}\\p{Zl}\\p{Zp}\\p{Default_Ignorable_Code_Point}\\x{2800}]{1,12}".boxed()
    } else {
        "[^/\\p{Cc}\\p{Cf}\\p{Zl}\\p{Zp}\\p{Default_Ignorable_Code_Point}\\x{2800}]{1,8}"
            .prop_filter("not a dot segment", |s| s != "." && s != "..")
            .boxed()
    }
}

/// Checks that `purl` is a fixed point of formatting, parsing and rebuilding.
fn assert_stable(purl: &Purl) -> Result<(), TestCaseError> {
    let canonical = purl.to_string();
    prop_assert!(canonical.len() <= MAX_PURL_LEN);
    prop_assert_eq!(Purl::parse(&canonical), Ok(purl.clone()));
    let rebuilt = Purl::new(
        purl.ty(),
        purl.namespace(),
        purl.name(),
        purl.version(),
        purl.qualifiers().clone(),
        purl.subpath(),
    );
    prop_assert_eq!(rebuilt, Ok(purl.clone()));
    // Scheme and type are case-insensitive.
    let rest = canonical.get(4 + purl.ty().len()..).unwrap_or_default();
    let upper = format!("PKG:{}{rest}", purl.ty().to_ascii_uppercase());
    prop_assert_eq!(Purl::parse(&upper), Ok(purl.clone()));
    Ok(())
}

proptest! {
    #[test]
    fn parse_never_panics(input in purl_like()) {
        let _ = Purl::parse(&input);
    }

    #[test]
    fn normalisation_is_idempotent(input in purl_like()) {
        if let Ok(purl) = Purl::parse(&input) {
            assert_stable(&purl)?;
        }
    }

    #[test]
    fn generated_purls_round_trip(
        ty in prop::sample::select(vec![
            "generic", "maven", "npm", "pypi", "pub", "golang", "github", "deb", "rpm",
            "vscode-extension", "git", "swift", "julia", "chrome-extension",
        ]),
        namespace in prop::option::of(prop::collection::vec(text(false), 1..4)),
        name in text(false),
        version in prop::option::of(text(true)),
        qualifiers in prop::collection::btree_map("[a-z][a-z0-9._-]{0,8}", text(true), 0..4),
        subpath in prop::option::of(prop::collection::vec(text(false), 1..4)),
    ) {
        // Other characters in a `pub` name are an error.
        let name = match ty {
            "pub" => format!("p{}", name.replace(|c: char| !c.is_ascii() || ":\\@%".contains(c), "")),
            _ => name,
        };
        let namespace = namespace.map(|segments| segments.join("/"));
        let subpath = subpath.map(|segments| segments.join("/"));
        let purl = Purl::new(
            ty,
            namespace.as_deref(),
            &name,
            version.as_deref(),
            qualifiers.clone(),
            subpath.as_deref(),
        );
        let Ok(purl) = purl else {
            return Err(TestCaseError::fail(format!("rejected: {purl:?}")));
        };
        assert_stable(&purl)?;
        if matches!(ty, "generic" | "maven" | "npm" | "golang") {
            // No type-specific rules: every component is kept as given.
            prop_assert_eq!(purl.namespace(), namespace.as_deref());
            prop_assert_eq!(purl.name(), name.as_str());
            prop_assert_eq!(purl.version(), version.as_deref());
            prop_assert_eq!(purl.qualifiers(), &qualifiers);
            prop_assert_eq!(purl.subpath(), subpath.as_deref());
        }
    }

    #[test]
    fn pypi_and_pub_names_are_normalised(name in "[A-Za-z0-9._-]{1,16}") {
        if let Ok(purl) = Purl::new("pypi", None, &name, None, [], None) {
            let n = purl.name();
            prop_assert!(!n.contains(['_', '.']) && !n.contains("--"), "{}", n);
            prop_assert!(!n.chars().any(|c| c.is_ascii_uppercase()), "{}", n);
        }
        if let Ok(purl) = Purl::new("pub", None, &name, None, [], None) {
            prop_assert!(purl.name().chars().all(|c| matches!(c, 'a'..='z' | '0'..='9' | '_')));
        }
    }
}
