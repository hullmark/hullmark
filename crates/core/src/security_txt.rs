//! Format checks for `security.txt` files (RFC 9116).

use std::time::{SystemTime, UNIX_EPOCH};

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
    /// The file is signed with OpenPGP, which is not checked yet. RFC 9116
    /// recommends signing, so the future `check` command will report this
    /// as a warning rather than an error.
    #[error("OpenPGP-signed files are not checked")]
    Signed,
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
    /// than a year, so the future `check` command will report this as a
    /// warning rather than an error.
    #[error("line {line}: Expires is more than a year ahead")]
    ExpiresTooFar {
        /// The line.
        line: usize,
    },
}

/// Checks the format of a `security.txt` file at the time `now`.
///
/// Every line must be empty, a `#` comment or `Field: value`, with LF or
/// CRLF line endings and no other control characters than tabs. Spaces
/// and tabs around a value are ignored. `Contact` (a
/// `mailto:`, `tel:` or `https://` URI) is required; `Expires` is required
/// once, as an RFC 3339 date-time after `now` and at most 366 days ahead.
/// `Preferred-Languages` may appear once; `Policy` and `Canonical` must be
/// `https://` URIs. Unknown fields are allowed, as RFC 9116 asks.
///
/// Returns every problem found; an empty list means the format is valid.
pub fn validate(text: &str, now: SystemTime) -> Vec<Problem> {
    if text.len() > MAX_SIZE {
        return vec![Problem::TooLarge];
    }
    if text.starts_with("-----BEGIN PGP SIGNED MESSAGE-----") {
        return vec![Problem::Signed];
    }
    let now = unix_seconds(now);
    let mut problems = Vec::new();
    let (mut contact, mut expires, mut languages) = (false, None, None);
    for (n, raw) in text.split('\n').enumerate() {
        let line = n + 1;
        let raw = raw.strip_suffix('\r').unwrap_or(raw);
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
                let ok = is_uri(value) && has_scheme(value, &["mailto:", "tel:", "https://"]);
                (!ok).then(|| invalid("Contact", "a mailto:, tel: or https:// URI"))
            }
            "expires" if expires.is_some() => Some(Problem::Repeated {
                line,
                field: "Expires",
            }),
            "expires" => {
                expires = Some(line);
                match parse_rfc3339(value) {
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
                let ok = is_uri(value) && has_scheme(value, &["https://"]);
                (!ok).then(|| invalid(field, "an https:// URI"))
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
    problems
}

/// Whitespace in the RFC 9116 grammar (`WSP`).
const WSP: [char; 2] = [' ', '\t'];

/// Field names are printable US-ASCII without `:` (RFC 5322).
fn valid_name(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(|b| b.is_ascii_graphic())
}

/// Whether `text` starts with one of `schemes`, ignoring ASCII case.
pub(crate) fn has_scheme(text: &str, schemes: &[&str]) -> bool {
    schemes.iter().any(|s| {
        text.get(..s.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(s))
    })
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

/// Seconds since the Unix epoch; times before it count as the epoch.
pub(crate) fn unix_seconds(time: SystemTime) -> i64 {
    time.duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// Days since 1970-01-01 for a proleptic Gregorian date
/// (H. Hinnant's `days_from_civil`).
pub(crate) fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m = i64::from(month);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn days_in_month(year: i64, month: u32) -> u32 {
    let next = if month == 12 {
        days_from_civil(year + 1, 1, 1)
    } else {
        days_from_civil(year, month + 1, 1)
    };
    u32::try_from(next - days_from_civil(year, month, 1)).unwrap_or(0)
}

/// Parses an RFC 3339 date-time, such as `2027-12-06T00:00:00Z` or
/// `2027-12-06t10:30:00.5+02:00`, into seconds since the Unix epoch.
fn parse_rfc3339(text: &str) -> Option<i64> {
    let b = text.as_bytes();
    let num = |range: std::ops::Range<usize>| -> Option<u32> {
        let digits = b.get(range)?;
        digits
            .iter()
            .all(u8::is_ascii_digit)
            .then(|| digits.iter().fold(0, |n, d| n * 10 + u32::from(d - b'0')))
    };
    let sep = |i: usize, c: u8| b.get(i).is_some_and(|x| x.eq_ignore_ascii_case(&c));
    let (year, month, day) = (i64::from(num(0..4)?), num(5..7)?, num(8..10)?);
    let (hour, minute, second) = (num(11..13)?, num(14..16)?, num(17..19)?);
    let shape = sep(4, b'-') && sep(7, b'-') && sep(10, b'T') && sep(13, b':') && sep(16, b':');
    let valid = (1..=12).contains(&month)
        && (1..=days_in_month(year, month)).contains(&day)
        && hour < 24
        && minute < 60
        && second <= 60;
    if !shape || !valid {
        return None;
    }
    let mut rest = &text[19..];
    if let Some(frac) = rest.strip_prefix('.') {
        let digits = frac.bytes().take_while(u8::is_ascii_digit).count();
        if digits == 0 {
            return None;
        }
        rest = &frac[digits..];
    }
    let offset = match rest.as_bytes() {
        [b'Z' | b'z'] => 0,
        [sign @ (b'+' | b'-'), _, _, b':', _, _] => {
            let (h, m) = (num(b.len() - 5..b.len() - 3)?, num(b.len() - 2..b.len())?);
            if h >= 24 || m >= 60 {
                return None;
            }
            let secs = i64::from(h * 3600 + m * 60);
            if *sign == b'+' { secs } else { -secs }
        }
        _ => return None,
    };
    // A leap second counts as the second before it.
    let second = second.min(59);
    let time = i64::from(hour * 3600 + minute * 60 + second);
    Some(days_from_civil(year, month, day) * 86_400 + time - offset)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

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
    fn dates_round_trip() {
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(days_from_civil(2026, 12, 7), 20_794);
        assert_eq!(days_in_month(2028, 2), 29);
        assert_eq!(days_in_month(2100, 2), 28);
    }

    #[test]
    fn parses_rfc3339() {
        let base = days_from_civil(2027, 12, 6) * 86_400;
        assert_eq!(parse_rfc3339("2027-12-06T00:00:00Z"), Some(base));
        assert_eq!(parse_rfc3339("2027-12-06t02:00:00.25+02:00"), Some(base));
        assert_eq!(parse_rfc3339("2027-12-05T23:00:00-01:00"), Some(base));
        for bad in [
            "2027-12-06",
            "2027-12-06 00:00:00Z",
            "2027-13-06T00:00:00Z",
            "2027-02-29T00:00:00Z",
            "2027-12-06T24:00:00Z",
            "2027-12-06T00:00:00",
            "2027-12-06T00:00:00.Z",
            "2027-12-06T00:00:00+0200",
            "2027-12-06T00:00:00+25:00",
            "2027-12-06T00:00:00Zjunk",
            "+027-12-06T00:00:00Z",
            "",
        ] {
            assert_eq!(parse_rfc3339(bad), None, "{bad}");
        }
    }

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
        assert_eq!(check(&"#".repeat(MAX_SIZE + 1)), [Problem::TooLarge]);
        assert_eq!(
            check("-----BEGIN PGP SIGNED MESSAGE-----\n"),
            [Problem::Signed]
        );
    }
}
