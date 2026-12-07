//! Draft security policy files: `SECURITY.md`, `security.txt` (RFC 9116)
//! and a support period section for a README.
//!
//! Values the user did not give become visible `[REPLACE: ...]`
//! placeholders. The drafts help prepare a disclosure policy; they do not
//! by themselves make a product meet the Cyber Resilience Act.

use std::time::SystemTime;

use crate::error::{Error, Result};
use crate::security_txt::{days_from_civil, has_scheme, is_language_tag, is_uri, unix_seconds};
use crate::text::snippet;

const SECURITY_MD: &str = include_str!("../../../templates/init/SECURITY.md");
const SECURITY_TXT: &str = include_str!("../../../templates/init/security.txt");
const SUPPORT_PERIOD: &str = include_str!("../../../templates/init/support-period.md");

/// The longest URI accepted.
const MAX_URI_LEN: usize = 2048;

/// The marker that starts every placeholder in the drafts.
pub const PLACEHOLDER: &str = "[REPLACE:";

fn invalid(what: &'static str, value: &str, reason: &'static str) -> Error {
    Error::InvalidValue {
        what,
        value: snippet(value, 80),
        reason,
    }
}

/// An address for vulnerability reports: a `mailto:` or `https://` URI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Contact(String);

impl Contact {
    /// Checks a contact URI.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidValue`] if it is longer than 2048 bytes, has
    /// characters a URI cannot have (spaces, control characters, quotes,
    /// `<`, `>`), is not `mailto:` with an address containing `@`, or not
    /// `https://` with a host (and no user name).
    pub fn parse(text: &str) -> Result<Self> {
        let ok = text.len() <= MAX_URI_LEN
            && is_uri(text)
            && if has_scheme(text, &["mailto:"]) {
                let to = text[7..].split('?').next().unwrap_or_default();
                to.split_once('@')
                    .is_some_and(|(user, host)| !user.is_empty() && !host.is_empty())
            } else {
                is_https(text)
            };
        if ok {
            Ok(Self(text.to_owned()))
        } else {
            Err(invalid(
                "contact",
                text,
                "use a mailto: address or an https:// URL, for example mailto:security@example.com",
            ))
        }
    }
}

/// An `https://` URL with a host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpsUrl(String);

impl HttpsUrl {
    /// Checks an HTTPS URL; `what` names it in the error.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidValue`] if it is longer than 2048 bytes, has
    /// characters a URI cannot have, or is not `https://` with a host (and
    /// no user name).
    pub fn parse(what: &'static str, text: &str) -> Result<Self> {
        if text.len() <= MAX_URI_LEN && is_uri(text) && is_https(text) {
            Ok(Self(text.to_owned()))
        } else {
            Err(invalid(what, text, "use an https:// URL"))
        }
    }
}

/// An `https://` URI whose authority is a non-empty host with an optional
/// numeric port, and no user name.
fn is_https(text: &str) -> bool {
    if !has_scheme(text, &["https://"]) {
        return false;
    }
    let authority = text[8..].split(['/', '?', '#']).next().unwrap_or_default();
    // The port follows the last `:` unless that is inside an IPv6 `[...]`.
    let host = match authority.rsplit_once(':') {
        Some((host, port)) if !port.contains(']') => {
            if !port.bytes().all(|b| b.is_ascii_digit()) {
                return false;
            }
            host
        }
        _ => authority,
    };
    !host.is_empty() && !host.contains('@')
}

/// Preferred languages for reports, as language tags (`en`, `pt-BR`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Languages(Vec<String>);

impl Languages {
    /// Parses a comma-separated list of 1 to 16 language tags.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidValue`] if the list is empty or longer than 16
    /// tags, or a tag is not letters, digits and hyphens in the form
    /// `en`, `pt-BR` or `zh-Hant-TW`.
    pub fn parse(text: &str) -> Result<Self> {
        let tags: Vec<String> = text.split(',').map(|t| t.trim().to_owned()).collect();
        if tags.len() <= 16 && tags.iter().all(|t| is_language_tag(t)) {
            Ok(Self(tags))
        } else {
            Err(invalid(
                "languages",
                text,
                "use comma-separated language tags, for example en,de",
            ))
        }
    }
}

impl Default for Languages {
    fn default() -> Self {
        Self(vec!["en".to_owned()])
    }
}

/// The last month of security updates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct YearMonth {
    year: u16,
    month: u8,
}

impl YearMonth {
    /// Parses `YYYY-MM`, with a year from 2000 to 9999.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidValue`] for any other text.
    pub fn parse(text: &str) -> Result<Self> {
        let parsed = text
            .split_once('-')
            .filter(|(y, m)| {
                y.len() == 4
                    && m.len() == 2
                    && (y.bytes().chain(m.bytes())).all(|b| b.is_ascii_digit())
            })
            .and_then(|(y, m)| Some((y.parse().ok()?, m.parse().ok()?)))
            .filter(|&(y, m)| (2000..=9999).contains(&y) && (1..=12).contains(&m));
        match parsed {
            Some((year, month)) => Ok(Self { year, month }),
            None => Err(invalid(
                "support end",
                text,
                "use the year and month as YYYY-MM, for example 2031-12",
            )),
        }
    }

    /// Whether the month ended before `now`.
    pub fn ended_before(self, now: SystemTime) -> bool {
        let next = if self.month == 12 {
            days_from_civil(i64::from(self.year) + 1, 1, 1)
        } else {
            days_from_civil(i64::from(self.year), u32::from(self.month) + 1, 1)
        };
        next * 86_400 <= unix_seconds(now)
    }

    fn month_name(self) -> &'static str {
        const NAMES: [&str; 12] = [
            "January",
            "February",
            "March",
            "April",
            "May",
            "June",
            "July",
            "August",
            "September",
            "October",
            "November",
            "December",
        ];
        NAMES[usize::from(self.month.clamp(1, 12) - 1)]
    }
}

/// What to put into the drafts; `None` leaves a placeholder.
#[derive(Debug, Clone, Default)]
pub struct Options {
    /// Address for vulnerability reports.
    pub contact: Option<Contact>,
    /// Where the policy (`SECURITY.md`) is published: the `Policy` field.
    pub policy_url: Option<HttpsUrl>,
    /// Where `security.txt` is published: the `Canonical` field.
    pub canonical: Option<HttpsUrl>,
    /// Preferred languages; English if not given.
    pub languages: Option<Languages>,
    /// The last month of security updates.
    pub support_until: Option<YearMonth>,
}

/// The drafted files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Drafts {
    /// `SECURITY.md`.
    pub security_md: String,
    /// `.well-known/security.txt`.
    pub security_txt: String,
    /// A "Support period" section for the README.
    pub support_period: String,
}

/// Drafts the files at the time `now`.
///
/// `Expires` in `security.txt` is midnight UTC 364 days after the day of
/// `now`: less than a year ahead, as RFC 9116 recommends. Text is the same
/// for the same options and day. Lines end with LF.
pub fn draft(options: &Options, now: SystemTime) -> Drafts {
    let expires_day = unix_seconds(now).div_euclid(86_400) + 364;
    let (y, m, d) = civil_from_days(expires_day);
    let expires = format!("{y:04}-{m:02}-{d:02}T00:00:00Z");
    let languages = options.languages.clone().unwrap_or_default().0.join(", ");
    let support = options.support_until.map(|s| {
        (
            format!("{:04}-{:02}", s.year, s.month),
            format!("the end of {} {}", s.month_name(), s.year),
        )
    });
    let (support_until, support_text) = support.unwrap_or_else(|| {
        (
            "[REPLACE: YYYY-MM]".to_owned(),
            "[REPLACE: month and year]".to_owned(),
        )
    });
    // Contact and URLs contain only URI characters, so a `<...>` autolink
    // shows them literally in Markdown.
    let md_contact = options.contact.as_ref().map_or_else(
        || "[REPLACE: email address or https:// URL for vulnerability reports]".to_owned(),
        |c| format!("<{}>", c.0),
    );
    let txt_contact = options.contact.as_ref().map_or_else(
        || "[REPLACE: mailto: address or https:// URL for vulnerability reports]".to_owned(),
        |c| c.0.clone(),
    );
    let field = |name: &str, url: &Option<HttpsUrl>, hint: &str| match url {
        Some(url) => format!("{name}: {}", url.0),
        None => format!("# {name}: [REPLACE: {hint}]"),
    };
    let policy = field(
        "Policy",
        &options.policy_url,
        "https:// URL of your SECURITY.md",
    );
    let canonical = field(
        "Canonical",
        &options.canonical,
        "https:// URL where this file is published",
    );
    Drafts {
        security_md: fill(
            SECURITY_MD,
            &[
                ("contact", &md_contact),
                ("languages", &languages),
                ("support_until", &support_until),
                ("support_until_text", &support_text),
            ],
        ),
        security_txt: fill(
            SECURITY_TXT,
            &[
                ("contact", &txt_contact),
                ("expires", &expires),
                ("policy", &policy),
                ("languages", &languages),
                ("canonical", &canonical),
            ],
        ),
        support_period: fill(SUPPORT_PERIOD, &[("support_until_text", &support_text)]),
    }
}

/// The date `(year, month, day)` of a day number from `security_txt::days_from_civil`.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    // Both values are small and positive by construction.
    let day = u32::try_from(doy - (153 * mp + 2) / 5 + 1).unwrap_or(1);
    let month = u32::try_from(if mp < 10 { mp + 3 } else { mp - 9 }).unwrap_or(1);
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

/// Replaces `{{key}}` with its value; unknown keys stay as they are.
/// Line endings become LF, also if the template was checked out with CRLF.
fn fill(template: &str, values: &[(&str, &str)]) -> String {
    let mut out = template.replace("\r\n", "\n");
    for (key, value) in values {
        out = out.replace(&format!("{{{{{key}}}}}"), value);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security_txt::{Problem, days_from_civil, validate};
    use std::time::{Duration, UNIX_EPOCH};

    fn at(year: i64, month: u32, day: u32, hour: i64) -> SystemTime {
        let secs = days_from_civil(year, month, day) * 86_400 + hour * 3600;
        UNIX_EPOCH + Duration::from_secs(secs.unsigned_abs())
    }

    fn full() -> Options {
        Options {
            contact: Some(Contact::parse("mailto:security@example.com").unwrap()),
            policy_url: Some(HttpsUrl::parse("policy", "https://example.com/SECURITY.md").unwrap()),
            canonical: Some(
                HttpsUrl::parse("canonical", "https://example.com/.well-known/security.txt")
                    .unwrap(),
            ),
            languages: Some(Languages::parse("en, de").unwrap()),
            support_until: Some(YearMonth::parse("2031-12").unwrap()),
        }
    }

    #[test]
    fn days_round_trip() {
        for days in [-1, 0, 59, 365, 10_957, 20_794, 2_932_896] {
            let (y, m, d) = civil_from_days(days);
            assert_eq!(days_from_civil(y, m, d), days);
        }
        assert_eq!(civil_from_days(days_from_civil(2028, 2, 29)), (2028, 2, 29));
    }

    #[test]
    fn drafts_with_all_options() {
        let drafts = draft(&full(), at(2026, 12, 7, 15));
        assert!(!drafts.security_md.contains("{{"));
        // The readiness rule `support.period` looks for this heading.
        assert!(drafts.security_md.contains("\n## Support period\n"));
        assert!(!drafts.security_txt.contains(PLACEHOLDER));
        insta::assert_snapshot!("security_md_full", drafts.security_md);
        insta::assert_snapshot!("security_txt_full", drafts.security_txt);
        insta::assert_snapshot!("support_period_full", drafts.support_period);
    }

    #[test]
    fn drafts_with_placeholders() {
        let drafts = draft(&Options::default(), at(2026, 12, 7, 15));
        for text in [
            &drafts.security_md,
            &drafts.security_txt,
            &drafts.support_period,
        ] {
            assert!(!text.contains("{{"), "{text}");
            assert!(text.contains(PLACEHOLDER), "{text}");
        }
        insta::assert_snapshot!("security_md_placeholders", drafts.security_md);
        insta::assert_snapshot!("security_txt_placeholders", drafts.security_txt);
        insta::assert_snapshot!("support_period_placeholders", drafts.support_period);
    }

    #[test]
    fn drafted_security_txt_passes_the_format_check() {
        // Also around leap days and the end of a year.
        for now in [
            at(2026, 12, 7, 15),
            at(2027, 2, 28, 23),
            at(2028, 2, 29, 0),
            at(2027, 12, 31, 23),
        ] {
            let drafts = draft(&full(), now);
            assert_eq!(
                validate(&drafts.security_txt, now),
                [],
                "{}",
                drafts.security_txt
            );
            // Still valid a day before it expires, not after.
            assert_eq!(
                validate(
                    &drafts.security_txt,
                    now + Duration::from_secs(362 * 86_400)
                ),
                []
            );
            let later = validate(
                &drafts.security_txt,
                now + Duration::from_secs(364 * 86_400),
            );
            assert!(matches!(later[..], [Problem::Expired { .. }]), "{later:?}");
        }
        // Without a contact, only the Contact placeholder is reported.
        let drafts = draft(&Options::default(), at(2026, 12, 7, 15));
        let problems = validate(&drafts.security_txt, at(2026, 12, 7, 15));
        assert!(
            matches!(
                problems[..],
                [Problem::InvalidValue {
                    field: "Contact",
                    ..
                }]
            ),
            "{problems:?}"
        );
    }

    #[test]
    fn contact_accepts_mailto_and_https_only() {
        for ok in [
            "mailto:security@example.com",
            "MAILTO:security@example.com?subject=Vulnerability%20report",
            "https://example.com/security",
            "https://example.com",
            "https://example.com:8443/report",
            "https://[2001:db8::1]/report",
            "https://[2001:db8::1]:443/",
        ] {
            assert!(Contact::parse(ok).is_ok(), "{ok}");
        }
        for bad in [
            "",
            "security@example.com",
            "javascript:alert(1)",
            "JavaScript://example.com/%0Aalert(1)",
            "data:text/html,x",
            "http://example.com/",
            "tel:+1-555-0100",
            "mailto:",
            "mailto:@example.com",
            "https://",
            "https://:443",
            "https://:443/report",
            "https://example.com:x/",
            "https://user@evil.example/",
            "https://example.com/a b",
            "https://example.com/\u{1b}[2J",
            "mailto:a@example.com\nPolicy: https://evil.example/",
            "https://example.com/<script>",
            "https://example.com/`x`",
            "https://example.com/%",
            "https://example.com/caf\u{e9}",
        ] {
            assert!(Contact::parse(bad).is_err(), "{bad:?}");
        }
        let long = format!("https://example.com/{}", "a".repeat(MAX_URI_LEN));
        assert!(Contact::parse(&long).is_err());
        let err = Contact::parse("javascript:\u{1b}[2J")
            .unwrap_err()
            .to_string();
        assert!(!err.contains('\u{1b}'), "{err}");
    }

    #[test]
    fn urls_languages_and_months_are_checked() {
        assert!(HttpsUrl::parse("policy", "https://example.com/p").is_ok());
        assert!(HttpsUrl::parse("policy", "mailto:a@example.com").is_err());
        assert!(HttpsUrl::parse("policy", "http://example.com/").is_err());
        assert_eq!(Languages::parse("en,pt-BR, zh-Hant-TW").unwrap().0.len(), 3);
        for bad in ["", "en,", "en;de", "englishlanguage", "e n", "en-", "-en"] {
            assert!(Languages::parse(bad).is_err(), "{bad:?}");
        }
        assert!(Languages::parse(&vec!["en"; 17].join(",")).is_err());
        let month = YearMonth::parse("2026-11").unwrap();
        assert!(month.ended_before(at(2026, 12, 1, 0)));
        assert!(!month.ended_before(at(2026, 11, 30, 23)));
        assert!(
            !YearMonth::parse("2026-12")
                .unwrap()
                .ended_before(at(2026, 12, 31, 23))
        );
        let month = YearMonth::parse("2031-02").unwrap();
        assert_eq!(
            (month.year, month.month, month.month_name()),
            (2031, 2, "February")
        );
        for bad in [
            "2031-13",
            "2031-00",
            "2031-1",
            "31-12",
            "1999-12",
            "2031/12",
            "+031-12",
            "2031-12-01",
        ] {
            assert!(YearMonth::parse(bad).is_err(), "{bad:?}");
        }
    }
}
