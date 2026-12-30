//! Looking for strings anywhere in a JSON value without storing it, and
//! the search for addresses with a password in an SBOM.

use std::borrow::Cow;
use std::fmt;
use std::marker::PhantomData;

use serde::Deserialize;
use serde::de::{self, IgnoredAny};

use super::read::from_json;
use crate::error::Result;

/// Which strings [`Mentions`] looks for, as bits.
pub(super) trait Pattern {
    /// The bits of `text`; 0 if it is not looked for.
    fn matches(text: &str) -> u16;

    /// The bits of an object, from those of all its values.
    fn object(values: u16) -> u16 {
        values
    }
}

/// The bits of all strings in a JSON value that `P` matches; keys do not
/// count. Nothing is stored; nesting is bounded by the parser.
pub(super) struct Mentions<P>(pub(super) u16, PhantomData<P>);

impl<P> Mentions<P> {
    fn new(found: u16) -> Self {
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
        Ok(Mentions::new(0))
    }

    fn visit_i64<E: de::Error>(self, _: i64) -> Result<Mentions<P>, E> {
        Ok(Mentions::new(0))
    }

    fn visit_u64<E: de::Error>(self, _: u64) -> Result<Mentions<P>, E> {
        Ok(Mentions::new(0))
    }

    fn visit_f64<E: de::Error>(self, _: f64) -> Result<Mentions<P>, E> {
        Ok(Mentions::new(0))
    }

    fn visit_unit<E: de::Error>(self) -> Result<Mentions<P>, E> {
        Ok(Mentions::new(0))
    }

    fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Mentions<P>, A::Error> {
        let mut found = 0;
        while let Some(item) = seq.next_element::<Mentions<P>>()? {
            found |= item.0;
        }
        Ok(Mentions::new(found))
    }

    fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> Result<Mentions<P>, A::Error> {
        let mut found = 0;
        while let Some((_, value)) = map.next_entry::<IgnoredAny, Mentions<P>>()? {
            found |= value.0;
        }
        Ok(Mentions::new(P::object(found)))
    }
}

/// Counts the components of a CycloneDX JSON document that have, in any
/// field, an address with a user name, password or token, such as
/// `git+https://user:token@example.com/lib.git` or
/// `https://example.com/lib.tgz?token=...`, also percent-encoded, or before
/// the host in a Swift package URL. The user name `git` alone is not
/// counted: it is the same for everyone (`git+ssh://git@github.com/...`). A
/// nested component counts as part of the one around it.
///
/// Lock files can hold such addresses, and SBOM tools copy them. Other
/// places and forms are not found, such as a token in a path or an address
/// without `://` in another type of package URL.
///
/// # Errors
/// [`Error::SbomInvalid`](crate::Error::SbomInvalid) if the document is not
/// valid JSON or `components` is not a list.
pub fn count_components_with_login(cyclonedx: &[u8]) -> Result<usize> {
    let json = cyclonedx.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(cyclonedx);
    let document: Components = from_json(json)?;
    let components = document.components.unwrap_or_default();
    Ok(components.iter().filter(|c| c.0 != 0).count())
}

#[derive(Deserialize)]
struct Components {
    components: Option<Vec<Mentions<AddressWithLogin>>>,
}

struct AddressWithLogin;

impl Pattern for AddressWithLogin {
    fn matches(text: &str) -> u16 {
        u16::from(is_address_with_login(text))
    }
}

fn is_address_with_login(text: &str) -> bool {
    if is_login_in_swift_purl(text) {
        return true;
    }
    // Every level counts: a decoded `?` or `/` in a password would end
    // the address, and a package URL can encode an encoded value.
    let mut text = Cow::Borrowed(text);
    for _ in 0..3 {
        if has_login(&text) {
            return true;
        }
        if !text.contains('%') {
            return false;
        }
        text = decode(&text).into();
    }
    has_login(&text)
}

/// `text` with percent-encoded ASCII characters decoded once; anything else
/// after a `%` is kept.
fn decode(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(i) = rest.find('%') {
        out.push_str(&rest[..i]);
        let code = rest.get(i + 1..i + 3);
        match code.and_then(|hex| u8::from_str_radix(hex, 16).ok()) {
            Some(byte) if byte.is_ascii() => {
                out.push(char::from(byte));
                rest = &rest[i + 3..];
            }
            _ => {
                out.push('%');
                rest = &rest[i + 1..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// Query parameters that hold a secret.
const SECRET_PARAMETERS: [&str; 10] = [
    "access_token",
    "api_key",
    "auth",
    "key",
    "passwd",
    "password",
    "private_token",
    "sig",
    "signature",
    "token",
];

fn has_login(text: &str) -> bool {
    text.split("://").skip(1).any(|rest| {
        let end = |c: char| c.is_whitespace() || "\"<>".contains(c);
        let address = rest.split(end).next().unwrap_or_default();
        is_login_before_host(address) || has_secret_parameter(address)
    })
}

/// Whether `user` in `user@host` is worth a warning.
fn is_login(user: &str) -> bool {
    !user.is_empty() && user != "git"
}

/// Syft leaves out the `https://` of a Swift package:
/// `pkg:swift/user:password%40example.com/acme/lib@1.0.0`. The path is split
/// before it is decoded: a version can hold an encoded `/`.
fn is_login_in_swift_purl(text: &str) -> bool {
    let Some(purl) = text.strip_prefix("pkg:swift/") else {
        return false;
    };
    let path = purl.split(['?', '#']).next().unwrap_or_default();
    path.split_once('/').is_some_and(|(host, _)| {
        (decode(host).rsplit_once('@')).is_some_and(|(user, _)| is_login(user))
    })
}

/// Whether `address`, without its scheme, starts with a user name or
/// password.
fn is_login_before_host(address: &str) -> bool {
    let end = address.find(['/', '\\', '?', '#']).unwrap_or(address.len());
    let (authority, rest) = address.split_at(end);
    if let Some((user, _)) = authority.rsplit_once('@') {
        return is_login(user);
    }
    let Some((_, last)) = authority.rsplit_once(':') else {
        return false;
    };
    if let Some(path) = rest.strip_prefix('/') {
        // A password with a `/`, also after digits that look like a port.
        let segment = path.split(['/', '?', '#']).next().unwrap_or_default();
        return (segment.split_once('@')).is_some_and(|(before, _)| !before.is_empty());
    }
    // Syft splits the name of a pnpm package at the last `@`, which leaves
    // `lib@https://user:password`. A port has only digits.
    let last = last.trim_end_matches([',', '.', ';', ')', '\'']);
    rest.is_empty() && !last.ends_with(']') && !last.bytes().all(|b| b.is_ascii_digit())
}

fn has_secret_parameter(address: &str) -> bool {
    address.split(['?', '&']).skip(1).any(|parameter| {
        let parameter = parameter.split('#').next().unwrap_or_default();
        (parameter.split_once('=')).is_some_and(|(key, value)| {
            !value.is_empty() && SECRET_PARAMETERS.contains(&key.to_ascii_lowercase().as_str())
        })
    })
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
            "https://user:p%3Fss@example.com/x",
            "https://user:12345/pass@example.com/x",
            "https://user:12/3@example.com",
            "https://user:pass@",
            "https://TOKEN@",
            "lib@https://user:pass",
            "https://example.com/lib.tgz?token=abc",
            "https://example.com/lib.tgz?a=b&Private_Token=abc#x",
            "pkg:npm/lib@1.0.0?download_url=https:%2F%2Fexample.com%2Flib.tgz%3Fsig%3Dabc",
            "pkg:swift/user%3Apass%40example.com/acme/lib@1.0.0",
            "pkg:swift/TOKEN%40github.com/acme/lib@1.0.0?package-id=1",
            "pkg:npm/lib@git%2Bhttps:%2F%2Fuser:pass%40example.com%2Frepo.git",
            "pkg:npm/lib@https:%2F%2Fuser:pass%40example.com%2Flib.tgz",
            "pkg:npm/lib%40https%3a/%2fuser%3apass@example.com%2Flib.tgz",
            "pkg:npm/lib@1.0.0?vcs_url=git%2Bhttps://user:pass%40example.com/repo.git",
            "pkg:npm/lib@https%253A%252F%252Fuser%253Apass%2540example.com",
        ] {
            assert!(is_address_with_login(text), "{text}");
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
            "pkg:npm/lib@1.0.0",
            // pnpm: `github:acme/lib`, and a local path.
            "pkg:npm/lib@https%3A%2F%2Fcodeload.github.com%2Facme%2Flib",
            "pkg:npm/rel@..%2Flib",
            "pkg:npm/foo@1.0%2Fx",
            "pkg:swift/github.com/acme/lib@1.0.0",
            "pkg:swift/git%40github.com:acme/lib@1.0.0",
            "git@github.com:acme/lib",
            "ssh://git@github.com/acme/lib",
            "git+ssh://github.com:acme/repo.git",
            "https://example.com:8080/@scope/lib",
            "https://example.com%3Fa%40b",
            "https://example.com/lib.tgz?token=&a=token#token=x",
            "100%",
            "50%\u{e9} %+1 https://example.com/%zz",
            "someone@example.com",
            "100% https://example.com",
        ] {
            assert!(!is_address_with_login(text), "{text}");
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
