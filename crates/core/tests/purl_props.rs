//! Property tests for package URL parsing and normalisation.

use hullmark_core::Purl;
use proptest::prelude::*;

/// Strings that look roughly like package URLs, to reach deeper parser paths.
fn purl_like() -> impl Strategy<Value = String> {
    prop_oneof![
        any::<String>(),
        "[pP][kK][gG]:[a-zA-Z0-9/@?#&=%.:_~+ -]{0,64}",
        "pkg:[a-z]{1,8}/[^\\p{Cc}]{0,32}",
    ]
}

/// Text without control characters; `/` excluded when `slash` is false.
fn text(slash: bool) -> BoxedStrategy<String> {
    if slash {
        "[^\\p{Cc}]{1,12}".boxed()
    } else {
        "[^/\\p{Cc}]{1,8}".boxed()
    }
}

proptest! {
    #[test]
    fn parse_never_panics(input in purl_like()) {
        let _ = Purl::parse(&input);
    }

    #[test]
    fn normalisation_is_idempotent(input in purl_like()) {
        if let Ok(purl) = Purl::parse(&input) {
            let canonical = purl.to_string();
            prop_assert_eq!(Purl::parse(&canonical), Ok(purl));
        }
    }

    #[test]
    fn generated_purls_round_trip(
        ty in prop::sample::select(vec![
            "generic", "maven", "npm", "pypi", "golang", "github", "deb", "rpm", "cargo",
        ]),
        namespace in prop::option::of(prop::collection::vec(text(false), 1..4)),
        name in text(true),
        version in prop::option::of(text(true)),
        qualifiers in prop::collection::btree_map("[a-z][a-z0-9._-]{0,8}", text(true), 0..4),
        subpath in prop::option::of(prop::collection::vec(
            text(false).prop_filter("not a dot segment", |s| s != "." && s != ".."),
            1..4,
        )),
    ) {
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
        prop_assert_eq!(Purl::parse(&purl.to_string()), Ok(purl.clone()));
        if ty == "generic" || ty == "maven" {
            // No type-specific rules: every component is kept as given.
            prop_assert_eq!(purl.namespace(), namespace.as_deref());
            prop_assert_eq!(purl.name(), name.as_str());
            prop_assert_eq!(purl.version(), version.as_deref());
            prop_assert_eq!(purl.qualifiers(), &qualifiers);
            prop_assert_eq!(purl.subpath(), subpath.as_deref());
        }
    }
}
