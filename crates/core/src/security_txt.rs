//! Format checks for `security.txt` files (RFC 9116).

use std::time::SystemTime;

use crate::time::{Timestamp, unix_seconds};

/// Files larger than this are not checked.
pub const MAX_SIZE: usize = 64 * 1024;

/// The latest `Expires` accepted: one year ahead, counting a leap day.
const MAX_EXPIRES_AHEAD: i64 = 366 * 86_400;

/// A problem found by [`validate`]. Line numbers start at 1.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Problem {
    /// The file is larger than [`MAX_SIZE`].
    #[error("the file is larger than {MAX_SIZE} bytes")]
    TooLarge,
    /// The file starts with a UTF-8 byte order mark, which readers can take
    /// for a part of the first line.
    #[error("starts with a byte order mark; save it as UTF-8 without BOM")]
    ByteOrderMark,
    /// The file has an OpenPGP cleartext signature, which is not verified.
    /// The fields are checked. RFC 9116 recommends signing, so `check`
    /// reports this as a warning rather than an error.
    #[error("the OpenPGP signature is not checked")]
    Signed,
    /// The file starts like one with an OpenPGP cleartext signature, but has
    /// no signature.
    #[error(
        "the OpenPGP signature is missing: the file starts like a signed one, but has no line \"{SIGNATURE}\"; it may be cut off, so sign and save it again"
    )]
    SignatureMissing,
    /// A `security.txt` field stands before the empty line that starts the
    /// signed text, where only headers such as `Hash: SHA512` belong.
    #[error(
        "line {line}: this field does not count, because the signed text starts after the first empty line; sign the file again"
    )]
    FieldBeforeSignedText {
        /// The first such line.
        line: usize,
    },
    /// A line has a control character other than the line ending.
    #[error("line {line}: control character")]
    ControlCharacter {
        /// The line.
        line: usize,
    },
    /// A line is neither empty, a comment (`#`) nor `Field: value`.
    #[error("line {line}: expected `Field: value` or a `#` comment")]
    InvalidLine {
        /// The line.
        line: usize,
    },
    /// A required field is missing.
    #[error("the required field {0} is missing")]
    Missing(&'static str),
    /// A field that may appear only once is repeated.
    #[error("line {line}: {field} may appear only once")]
    Repeated {
        /// The line of the repetition.
        line: usize,
        /// The field.
        field: &'static str,
    },
    /// A field value is not in the required form.
    #[error("line {line}: {field} must be {expected}")]
    InvalidValue {
        /// The line.
        line: usize,
        /// The field.
        field: &'static str,
        /// What the value must be.
        expected: &'static str,
    },
    /// `Expires` is not in the future.
    #[error("line {line}: the Expires date has passed")]
    Expired {
        /// The line.
        line: usize,
    },
    /// `Expires` is more than a year ahead. RFC 9116 only recommends less
    /// than a year, so `check` reports this as a warning rather than an error.
    #[error("line {line}: Expires is more than a year ahead")]
    ExpiresTooFar {
        /// The line.
        line: usize,
    },
}

/// Whether the last part of a `/`-separated path is `security.txt`, in any
/// letter case.
pub fn is_named(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    name.eq_ignore_ascii_case("security.txt")
}

/// Checks the format of a `security.txt` file at the time `now`.
///
/// Every line must be empty, a `#` comment or `Field: value`, with LF or
/// CRLF line endings and no other control characters than tabs. Spaces
/// and tabs around a value are ignored. `Contact` (a `mailto:` URI with an
/// address before any `?`, a `tel:` URI with a number or an `https://` URI
/// with a host) is required; `Expires` is required once, as an RFC 3339
/// date-time after `now` and at most 366 days ahead. `Preferred-Languages`
/// may appear once; `Policy` and `Canonical` must be `https://` URIs with a
/// host. Unknown fields are allowed, as RFC 9116 asks.
///
/// A byte order mark is a problem; the text after it is checked as usual.
/// In a file with an OpenPGP cleartext signature, the lines from the first
/// empty line to the signature are checked, and [`Problem::Signed`] is added.
/// Before that empty line are headers such as `Hash: SHA512`, which are not
/// read as fields. Without a signature after the text,
/// [`Problem::SignatureMissing`] is added instead.
///
/// Returns every problem found; an empty list means the format is valid.
pub fn validate(text: &str, now: SystemTime) -> Vec<Problem> {
    if text.len() > MAX_SIZE {
        return vec![Problem::TooLarge];
    }
    let unmarked = text.strip_prefix('\u{feff}');
    let text = unmarked.unwrap_or(text);
    let signed = text.lines().next().map(str::trim_end) == Some(SIGNED_MESSAGE);
    let now = unix_seconds(now);
    let mut problems = Vec::new();
    if unmarked.is_some() {
        problems.push(Problem::ByteOrderMark);
    }
    let (mut contact, mut expires, mut languages) = (false, None, None);
    // For a signed file: whether we are before the signed text, whether a
    // field was found there, and whether the text ends with a signature.
    let (mut in_headers, mut misplaced, mut signature) = (signed, false, false);
    for (n, raw) in text.split('\n').enumerate() {
        let line = n + 1;
        let mut raw = raw.strip_suffix('\r').unwrap_or(raw);
        if signed {
            if n == 0 {
                continue;
            }
            if raw.trim_end() == SIGNATURE {
                signature = true;
                break;
            }
            if in_headers {
                in_headers = !raw.trim_matches(WSP).is_empty();
                if !misplaced && is_known_field(raw) {
                    misplaced = true;
                    problems.push(Problem::FieldBeforeSignedText { line });
                }
                continue;
            }
            // Signing puts `- ` before lines that start with a dash.
            raw = raw.strip_prefix("- ").unwrap_or(raw);
        }
        if raw.chars().any(|c| c.is_control() && c != '\t') {
            problems.push(Problem::ControlCharacter { line });
            continue;
        }
        if raw.trim_matches(WSP).is_empty() || raw.starts_with('#') {
            continue;
        }
        let Some((name, value)) = raw.split_once(':').filter(|(name, _)| valid_name(name)) else {
            problems.push(Problem::InvalidLine { line });
            continue;
        };
        let value = value.trim_matches(WSP);
        let invalid = |field, expected| Problem::InvalidValue {
            line,
            field,
            expected,
        };
        let problem = match name.to_ascii_lowercase().as_str() {
            "contact" => {
                contact = true;
                let ok = is_uri(value)
                    && (is_mailto(value) || is_tel(value) || https_authority(value).is_some());
                (!ok).then(|| invalid("Contact", CONTACT_FORM))
            }
            "expires" if expires.is_some() => Some(Problem::Repeated {
                line,
                field: "Expires",
            }),
            "expires" => {
                expires = Some(line);
                match Timestamp::parse_rfc3339(value).map(Timestamp::unix) {
                    None => Some(invalid("Expires", "an RFC 3339 date-time")),
                    Some(t) if t <= now => Some(Problem::Expired { line }),
                    Some(t) if t - now > MAX_EXPIRES_AHEAD => Some(Problem::ExpiresTooFar { line }),
                    Some(_) => None,
                }
            }
            "preferred-languages" if languages.is_some() => Some(Problem::Repeated {
                line,
                field: "Preferred-Languages",
            }),
            "preferred-languages" => {
                languages = Some(line);
                let ok = value.split(',').all(|t| is_language_tag(t.trim()));
                (!ok).then(|| invalid("Preferred-Languages", "comma-separated language tags"))
            }
            field @ ("policy" | "canonical") => {
                let field = if field == "policy" {
                    "Policy"
                } else {
                    "Canonical"
                };
                let ok = is_uri(value) && https_authority(value).is_some();
                (!ok).then(|| invalid(field, "an https:// URI with a host"))
            }
            _ => None,
        };
        problems.extend(problem);
    }
    if !contact {
        problems.push(Problem::Missing("Contact"));
    }
    if expires.is_none() {
        problems.push(Problem::Missing("Expires"));
    }
    if signed {
        problems.push(if signature {
            Problem::Signed
        } else {
            Problem::SignatureMissing
        });
    }
    problems
}

/// The first line of a text with an OpenPGP cleartext signature.
const SIGNED_MESSAGE: &str = "-----BEGIN PGP SIGNED MESSAGE-----";

/// The line that ends the signed text.
const SIGNATURE: &str = "-----BEGIN PGP SIGNATURE-----";

/// What `Contact` must be.
const CONTACT_FORM: &str = "a mailto: URI with an address that contains @, a tel: URI with a number or an https:// URI with a host";

/// Whitespace in the RFC 9116 grammar (`WSP`).
const WSP: [char; 2] = [' ', '\t'];

/// Whether a line is one of the fields that [`validate`] checks.
fn is_known_field(line: &str) -> bool {
    let name = line.split_once(':').map_or("", |(name, _)| name);
    [
        "Contact",
        "Expires",
        "Preferred-Languages",
        "Policy",
        "Canonical",
    ]
    .iter()
    .any(|field| name.eq_ignore_ascii_case(field))
}

/// Field names are printable US-ASCII without `:` (RFC 5322).
fn valid_name(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(|b| b.is_ascii_graphic())
}

/// What follows `scheme` at the start of `text`, ignoring ASCII case.
fn after_scheme<'a>(text: &'a str, scheme: &str) -> Option<&'a str> {
    let (head, rest) = text.split_at_checked(scheme.len())?;
    head.eq_ignore_ascii_case(scheme).then_some(rest)
}

/// Whether a URI is `mailto:` with an address containing `@` before any `?`.
pub(crate) fn is_mailto(uri: &str) -> bool {
    after_scheme(uri, "mailto:")
        .and_then(|rest| rest.split('?').next()?.split_once('@'))
        .is_some_and(|(user, host)| !user.is_empty() && !host.is_empty())
}

/// Whether a URI is `tel:` with a digit before any parameters.
fn is_tel(uri: &str) -> bool {
    after_scheme(uri, "tel:")
        .and_then(|rest| rest.split(';').next())
        .is_some_and(|number| number.bytes().any(|b| b.is_ascii_digit()))
}

/// The authority (`user@host:port`) of an `https://` URI, if it has a host
/// and the port, if any, is numeric.
pub(crate) fn https_authority(uri: &str) -> Option<&str> {
    let authority = after_scheme(uri, "https://")?
        .split(['/', '?', '#'])
        .next()?;
    let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    // The port follows the last `:` unless that is inside an IPv6 `[...]`.
    let host = match host.rsplit_once(':') {
        Some((host, port)) if !port.contains(']') => {
            if !port.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            host
        }
        _ => host,
    };
    (!host.is_empty()).then_some(authority)
}

/// Whether `text` is a URI made of the characters RFC 3986 allows, with
/// a scheme and valid percent-escapes. Spaces, quotes, `<`, `>`, `\`,
/// backquotes and control characters are rejected.
pub(crate) fn is_uri(text: &str) -> bool {
    let bytes = text.as_bytes();
    let scheme_ok = text.split_once(':').is_some_and(|(scheme, _)| {
        scheme.starts_with(|c: char| c.is_ascii_alphabetic())
            && scheme
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b))
    });
    scheme_ok
        && bytes.iter().enumerate().all(|(i, &b)| match b {
            b'%' => bytes
                .get(i + 1..i + 3)
                .is_some_and(|h| h.iter().all(u8::is_ascii_hexdigit)),
            _ => b.is_ascii_alphanumeric() || b"-._~:/?#[]@!$&'()*+,;=".contains(&b),
        })
}

/// A language tag in the simple form `en`, `pt-BR` or `zh-Hant-TW`.
pub(crate) fn is_language_tag(tag: &str) -> bool {
    let mut parts = tag.split('-');
    let primary = parts.next().unwrap_or_default();
    (1..=8).contains(&primary.len())
        && primary.bytes().all(|b| b.is_ascii_alphabetic())
        && parts.all(|p| (1..=8).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_alphanumeric()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::time::days_from_civil;
    use std::time::{Duration, UNIX_EPOCH};

    /// 2026-12-07T12:00:00Z.
    fn now() -> SystemTime {
        let secs = days_from_civil(2026, 12, 7) * 86_400 + 12 * 3600;
        UNIX_EPOCH + Duration::from_secs(secs.unsigned_abs())
    }

    fn check(text: &str) -> Vec<Problem> {
        validate(text, now())
    }

    const VALID: &str = "# comment\nContact: mailto:security@example.com\nContact: https://example.com/report\nExpires: 2027-06-01T00:00:00Z\nPreferred-Languages: en, de\nPolicy: https://example.com/SECURITY.md\nX-Other: anything goes\n";

    #[test]
    fn accepts_a_valid_file_with_lf_or_crlf() {
        assert_eq!(check(VALID), []);
        assert_eq!(check(&VALID.replace('\n', "\r\n")), []);
        // Whitespace around values and on blank lines is allowed.
        assert_eq!(
            check(&VALID.replace('\n', " \t\n").replace(": ", ":\t")),
            []
        );
        assert_eq!(check(&format!("{VALID}  \r\n")), []);
    }

    #[test]
    fn reports_missing_and_repeated_fields() {
        assert_eq!(
            check("# nothing\n"),
            [Problem::Missing("Contact"), Problem::Missing("Expires")]
        );
        let twice = format!("{VALID}Expires: 2027-06-01T00:00:00Z\nPreferred-Languages: en\n");
        assert_eq!(
            check(&twice),
            [
                Problem::Repeated {
                    line: 8,
                    field: "Expires"
                },
                Problem::Repeated {
                    line: 9,
                    field: "Preferred-Languages"
                }
            ]
        );
    }

    #[test]
    fn checks_the_expires_window() {
        let with = |expires: &str| {
            check(&format!(
                "Contact: mailto:a@example.com\nExpires: {expires}\n"
            ))
        };
        assert_eq!(with("2027-12-07T12:00:00Z"), []);
        assert_eq!(with("2026-12-07T12:00:00Z"), [Problem::Expired { line: 2 }]);
        assert_eq!(
            with("2027-12-08T12:00:01Z"),
            [Problem::ExpiresTooFar { line: 2 }]
        );
        assert!(matches!(
            with("next year")[..],
            [Problem::InvalidValue {
                field: "Expires",
                ..
            }]
        ));
    }

    #[test]
    fn rejects_bad_lines_and_values() {
        let base = "Contact: mailto:a@example.com\nExpires: 2027-06-01T00:00:00Z\n";
        let cases = [
            ("no colon here", Problem::InvalidLine { line: 3 }),
            (" Indented: x", Problem::InvalidLine { line: 3 }),
            (": empty name", Problem::InvalidLine { line: 3 }),
            ("Policy: x\u{1b}[2J", Problem::ControlCharacter { line: 3 }),
            ("Contact: a\rb", Problem::ControlCharacter { line: 3 }),
        ];
        for (line, problem) in cases {
            assert_eq!(check(&format!("{base}{line}\n")), [problem], "{line}");
        }
        for (line, field) in [
            ("Contact: javascript:alert(1)", "Contact"),
            ("Contact: http://example.com", "Contact"),
            ("Contact: security@example.com", "Contact"),
            ("Contact: https://example.com/a b", "Contact"),
            ("Contact: https://example.com/%zz", "Contact"),
            // A scheme alone is not an address.
            ("Contact: mailto:", "Contact"),
            ("Contact: mailto:security", "Contact"),
            ("Contact: mailto:security@", "Contact"),
            ("Contact: mailto:security%40example.com", "Contact"),
            ("Contact: MAILTO:@example.com", "Contact"),
            ("Contact: mailto:?subject=a@example.com", "Contact"),
            ("Contact: tel:", "Contact"),
            ("Contact: tel:+", "Contact"),
            ("Contact: tel:;ext=1", "Contact"),
            ("Contact: https://", "Contact"),
            ("Contact: https:///report", "Contact"),
            ("Contact: https://?a", "Contact"),
            ("Contact: https://:443/", "Contact"),
            ("Contact: https://user@/", "Contact"),
            ("Policy: https://", "Policy"),
            ("Canonical: https:///.well-known/security.txt", "Canonical"),
            ("Policy: http://example.com/", "Policy"),
            ("Canonical: <https://example.com/>", "Canonical"),
            ("Preferred-Languages: en; de", "Preferred-Languages"),
        ] {
            let problems = check(&format!("{base}{line}\n"));
            assert!(
                matches!(problems[..], [Problem::InvalidValue { line: 3, field: f, .. }] if f == field),
                "{line}: {problems:?}"
            );
        }
        for contact in [
            "MAILTO:security@example.com?subject=a%20b",
            "mailto:security%2Buri%2Bencoded@example.com",
            "mailto:a@example.com,b@example.com",
            "tel:+1-201-555-0123",
            "tel:911;phone-context=+1",
            "HTTPS://example.com",
            "https://user@example.com:8443/report?a@b:c",
            "https://[2001:db8::1]/",
        ] {
            assert_eq!(
                check(&format!("{base}Contact: {contact}\n")),
                [],
                "{contact}"
            );
        }
        assert_eq!(check(&"#".repeat(MAX_SIZE + 1)), [Problem::TooLarge]);
    }

    #[test]
    fn a_byte_order_mark_is_the_only_problem_of_a_valid_file() {
        let marked = format!("\u{feff}{VALID}");
        assert_eq!(check(&marked), [Problem::ByteOrderMark]);
        let contact_first = marked.replace("# comment\n", "");
        assert_eq!(check(&contact_first), [Problem::ByteOrderMark]);
        assert_eq!(
            check(&format!("\u{feff}{}", sign(VALID))),
            [Problem::ByteOrderMark, Problem::Signed]
        );
    }

    /// `text` as `gpg --clearsign` writes it, with a made-up signature.
    fn sign(text: &str) -> String {
        let text = text.replace("\n-", "\n- -");
        format!(
            "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\n{text}-----BEGIN PGP SIGNATURE-----\n\niHUEARYKAB0WIQ\n=abcd\n-----END PGP SIGNATURE-----\n"
        )
    }

    #[test]
    fn checks_the_fields_of_a_signed_file() {
        for text in [sign(VALID), sign(VALID).replace('\n', "\r\n")] {
            assert_eq!(check(&text), [Problem::Signed], "{text}");
        }
        assert_eq!(
            check(&sign(
                "Contact: mailto:\nExpires: 2020-06-01T00:00:00Z\n-X: a\nno colon\n"
            )),
            [
                Problem::InvalidValue {
                    line: 4,
                    field: "Contact",
                    expected: CONTACT_FORM
                },
                Problem::Expired { line: 5 },
                Problem::InvalidLine { line: 7 },
                Problem::Signed
            ]
        );
        let missing = [
            Problem::Missing("Contact"),
            Problem::Missing("Expires"),
            Problem::Signed,
        ];
        assert_eq!(check(&sign("# no Contact: here\n")), missing);
        // Text after the signature is not signed.
        assert_eq!(check(&format!("{}{VALID}", sign("# a\n"))), missing);
    }

    #[test]
    fn a_signed_file_without_a_signature_is_cut_off() {
        let whole = sign(VALID);
        let (cut, _) = whole.split_once(SIGNATURE).unwrap();
        for text in [cut.to_owned(), cut.replace('\n', "\r\n")] {
            assert_eq!(check(&text), [Problem::SignatureMissing], "{text}");
        }
        assert_eq!(
            check(&format!("{SIGNED_MESSAGE}\n")),
            [
                Problem::Missing("Contact"),
                Problem::Missing("Expires"),
                Problem::SignatureMissing
            ]
        );
    }

    #[test]
    fn headers_of_the_signature_are_not_fields() {
        // Several headers, and an empty line with spaces.
        let headers = "Hash: SHA256\nHash: SHA512\nNotDashEscaped: You need GnuPG\n \n";
        let text = sign(VALID).replace("Hash: SHA512\n\n", headers);
        assert_eq!(check(&text), [Problem::Signed]);
        // Without the empty line, no field is signed.
        for (header, line) in [("", 3), ("Hash: SHA512\n", 4)] {
            let text = sign(VALID).replace("Hash: SHA512\n\n", header);
            assert_eq!(
                check(&text),
                [
                    Problem::FieldBeforeSignedText { line },
                    Problem::Missing("Contact"),
                    Problem::Missing("Expires"),
                    Problem::Signed
                ],
                "{text}"
            );
        }
        let text = sign(VALID).replace("SHA512\n", "SHA512\ncontact: tel:1\n");
        assert_eq!(
            check(&text),
            [Problem::FieldBeforeSignedText { line: 3 }, Problem::Signed]
        );
    }
}
