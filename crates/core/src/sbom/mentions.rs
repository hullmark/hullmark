//! Looking for strings anywhere in a JSON value without storing it, and
//! the search for addresses with a password in an SBOM.

use std::fmt;
use std::marker::PhantomData;

use serde::Deserialize;
use serde::de::{self, IgnoredAny};

use super::read::from_json;
use crate::error::Result;

/// Which strings [`Mentions`] looks for.
pub(super) trait Pattern {
    fn matches(text: &str) -> bool;
}

/// Whether a JSON value contains a string that `P` matches; keys do not
/// count. Nothing is stored; nesting is bounded by the parser.
pub(super) struct Mentions<P>(pub(super) bool, PhantomData<P>);

impl<P> Mentions<P> {
    fn new(found: bool) -> Self {
        Self(found, PhantomData)
    }
}

impl<'de, P: Pattern> Deserialize<'de> for Mentions<P> {
    fn deserialize<D: de::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(MentionsVisitor(PhantomData))
    }
}

struct MentionsVisitor<P>(PhantomData<P>);

impl<'de, P: Pattern> de::Visitor<'de> for MentionsVisitor<P> {
    type Value = Mentions<P>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("any JSON value")
    }

    fn visit_str<E: de::Error>(self, text: &str) -> Result<Mentions<P>, E> {
        Ok(Mentions::new(P::matches(text)))
    }

    fn visit_bool<E: de::Error>(self, _: bool) -> Result<Mentions<P>, E> {
        Ok(Mentions::new(false))
    }

    fn visit_i64<E: de::Error>(self, _: i64) -> Result<Mentions<P>, E> {
        Ok(Mentions::new(false))
    }

    fn visit_u64<E: de::Error>(self, _: u64) -> Result<Mentions<P>, E> {
        Ok(Mentions::new(false))
    }

    fn visit_f64<E: de::Error>(self, _: f64) -> Result<Mentions<P>, E> {
        Ok(Mentions::new(false))
    }

    fn visit_unit<E: de::Error>(self) -> Result<Mentions<P>, E> {
        Ok(Mentions::new(false))
    }

    fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Mentions<P>, A::Error> {
        let mut found = false;
        while let Some(item) = seq.next_element::<Mentions<P>>()? {
            found |= item.0;
        }
        Ok(Mentions::new(found))
    }

    fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> Result<Mentions<P>, A::Error> {
        let mut found = false;
        while let Some((_, value)) = map.next_entry::<IgnoredAny, Mentions<P>>()? {
            found |= value.0;
        }
        Ok(Mentions::new(found))
    }
}

/// Counts the components of a CycloneDX JSON document that have, in any
/// field, an address with a user name or password, such as
/// `git+https://user:token@example.com/lib.git`, also percent-encoded in a
/// package URL. The user name `git` alone is not counted: it is the same for
/// everyone (`git+ssh://git@github.com/...`). A nested component counts as
/// part of the one around it.
///
/// Lock files can hold such addresses, and SBOM tools copy them. Addresses
/// without `://` are not found.
///
/// # Errors
/// [`Error::SbomInvalid`](crate::Error::SbomInvalid) if the document is not
/// valid JSON or `components` is not a list.
pub fn count_components_with_login(cyclonedx: &[u8]) -> Result<usize> {
    let json = cyclonedx.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(cyclonedx);
    let document: Components = from_json(json)?;
    let components = document.components.unwrap_or_default();
    Ok(components.iter().filter(|c| c.0).count())
}

#[derive(Deserialize)]
struct Components {
    components: Option<Vec<Mentions<AddressWithLogin>>>,
}

struct AddressWithLogin;

impl Pattern for AddressWithLogin {
    fn matches(text: &str) -> bool {
        let mut text = std::borrow::Cow::Borrowed(text);
        // A package URL can encode a value that was encoded before.
        for _ in 0..3 {
            if !text.contains('%') {
                break;
            }
            let mut decoded = text.into_owned();
            for (code, plain) in [
                ("%3A", ":"),
                ("%3a", ":"),
                ("%2F", "/"),
                ("%2f", "/"),
                ("%40", "@"),
                ("%25", "%"),
            ] {
                decoded = decoded.replace(code, plain);
            }
            text = decoded.into();
        }
        text.split("://").skip(1).any(|rest| {
            let end = |c: char| c.is_whitespace() || "/\\?#\"<>".contains(c);
            let authority = rest.split(end).next().unwrap_or_default();
            if let Some((user, _)) = authority.rsplit_once('@') {
                return !user.is_empty() && user != "git";
            }
            // Syft splits the name of a pnpm package at the last `@`, which
            // leaves `lib@https://user:password`. A port has only digits.
            authority.rsplit_once(':').is_some_and(|(_, last)| {
                let last = last.trim_end_matches([',', '.', ';', ')', '\'']);
                !last.ends_with(']') && !last.bytes().all(|b| b.is_ascii_digit())
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_with_a_login_are_found() {
        for text in [
            "git+https://x-token:TOKEN@example.com/repo.git",
            "https://TOKEN@example.com/repo.git",
            "https://git:TOKEN@example.com/repo.git",
            "see https://user:pass@example.com/lib-1.0.tgz.",
            "https://user:p%40ss@example.com/x",
            "https://user:p/ss@example.com/x",
            "lib@https://user:pass",
            "pkg:npm/lib@git%2Bhttps:%2F%2Fuser:pass%40example.com%2Frepo.git",
            "pkg:npm/lib%40https%3a/%2fuser%3apass@example.com%2Flib.tgz",
            "pkg:npm/lib@1.0.0?vcs_url=git%2Bhttps://user:pass%40example.com/repo.git",
            "pkg:npm/lib@https%253A%252F%252Fuser%253Apass%2540example.com",
        ] {
            assert!(AddressWithLogin::matches(text), "{text}");
        }
    }

    #[test]
    fn other_text_is_not() {
        for text in [
            "",
            "lodash",
            "https://example.com/@scope/lib",
            "https://example.com:8080/lib?a=b@c",
            "http://localhost:8080, or http://[::1]/",
            "git+ssh://git@github.com/acme/repo.git",
            "pkg:npm/%40scope/lib@1.0.0?download_url=https://example.com/lib@1.tgz",
            "someone@example.com",
            "100% https://example.com",
        ] {
            assert!(!AddressWithLogin::matches(text), "{text}");
        }
    }

    #[test]
    fn components_are_counted_once() {
        let address = "https://user:pass@example.com/x";
        let document = format!(
            r#"{{"components": [
            {{"name": "a@{address}", "externalReferences": [{{"url": "{address}"}}]}},
            {{"name": "b", "properties": [{{"name": "resolved", "value": "{address}"}}]}},
            {{"name": "c", "components": [{{"name": "d", "version": "{address}"}}]}},
            {{"name": "e", "purl": "pkg:npm/e@1.0.0", "x": [1, -1, 1.5, true, null]}}],
            "dependencies": [{{"ref": "{address}"}}]}}"#
        );
        assert_eq!(count_components_with_login(document.as_bytes()).unwrap(), 3);
        assert_eq!(count_components_with_login(b"\xEF\xBB\xBF{}").unwrap(), 0);
        assert!(count_components_with_login(b"[").is_err());
    }
}
