//! The CISA Known Exploited Vulnerabilities (KEV) catalog.
//!
//! [`KevCatalog::from_json_bytes`] reads the JSON catalog and
//! [`KevCatalog::known_exploited`] matches the IDs of a vulnerability
//! against it; neither uses the network. With the `net` feature, `fetch`
//! downloads the catalog through the cache of the network client
//! (`net::Client::get_checked`) and holds back a download that lacks too
//! many CVE IDs of the cached copy.
//!
//! The catalog is untrusted input, read as a stream with limits on size
//! ([`MAX_KEV_SIZE`]) and number of entries ([`MAX_KEV_ENTRIES`]). Only
//! damage to its structure rejects it as a whole: invalid JSON, anything
//! after the JSON value, an array where an object belongs, a key repeated
//! in an entry or at the top level, or a missing `vulnerabilities` array.
//! Problems in single fields do not: an entry with a usable `cveID` is
//! always kept, because a dropped entry would hide a known exploited
//! vulnerability. Such problems are counted in [`KevCatalog::warnings`].
//! Fields not listed in [`KevEntry`] are ignored.

use std::fmt;

use serde::Deserialize;
use serde::de::value::MapAccessDeserializer;
use serde::de::{self, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};

use crate::error::{Error, Result};
use crate::text::snippet;

#[cfg(feature = "net")]
mod removals;

/// Where the catalog is downloaded from.
pub const KEV_URL: &str =
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";

/// Largest accepted catalog, in bytes (16 MiB; the catalog had about
/// 1,500 entries and 1.5 MB in 2026).
pub const MAX_KEV_SIZE: u64 = 16 * 1024 * 1024;

/// Most entries accepted in a catalog.
pub const MAX_KEV_ENTRIES: usize = 50_000;

/// Fewest entries `fetch` (with the `net` feature) accepts: a much shorter catalog is a damaged or
/// wrong file, and using it would hide known exploited vulnerabilities.
pub const MIN_KEV_ENTRIES: usize = 1000;

/// Longest kept `vendorProject` or `product`, in characters; longer values
/// are cut to one character less and end with `…` (U+2026).
pub const MAX_KEV_FIELD_LEN: usize = 256;

/// Longest accepted `catalogVersion` or `dateReleased`, in bytes.
const MAX_HEADER_LEN: usize = 64;

/// Longest text from the catalog quoted in an error or a warning.
const QUOTE_CHARS: usize = 40;

/// Whether CISA knows of ransomware campaigns that use a vulnerability
/// (`knownRansomwareCampaignUse`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RansomwareUse {
    /// `Known` (any letter case, surrounding whitespace ignored, also with
    /// text after it).
    Known,
    /// `Unknown`, or the field is missing.
    Unknown,
    /// Any other value, including `null` and other values that are not
    /// strings; counted in [`KevCatalog::warnings`]. CISA writes only
    /// `Known` or `Unknown`, so anything else may be a change of the format
    /// and is shown rather than read as `Unknown`.
    Unrecognized,
}

/// One entry of the catalog, reduced to the fields hullmark uses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KevEntry {
    /// The CVE ID in upper case, for example `CVE-2021-44228`.
    pub cve_id: String,
    /// When the vulnerability was added to the catalog (`YYYY-MM-DD`);
    /// `None` if missing or not a valid date.
    pub date_added: Option<String>,
    /// The vendor or project, at most [`MAX_KEV_FIELD_LEN`] characters.
    /// Untrusted: escape it before display.
    pub vendor_project: Option<String>,
    /// The product, at most [`MAX_KEV_FIELD_LEN`] characters. Untrusted:
    /// escape it before display.
    pub product: Option<String>,
    /// Known use in ransomware campaigns.
    pub ransomware: RansomwareUse,
    /// The remediation deadline for US federal agencies (`YYYY-MM-DD`);
    /// `None` if missing or not a valid date.
    pub due_date: Option<String>,
}

/// The result of matching one vulnerability against the catalog with
/// [`KevCatalog::known_exploited`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownExploited {
    /// The matching CVE IDs, sorted, in upper case.
    pub cve_ids: Vec<String>,
    /// The earliest valid `dateAdded` of the matching entries; `None` if
    /// none has one.
    pub date_added: Option<String>,
    /// [`RansomwareUse::Known`] if any matching entry says so, otherwise
    /// [`RansomwareUse::Unrecognized`] if any has an unrecognized value.
    pub ransomware: RansomwareUse,
}

/// The KEV catalog: entries sorted by CVE ID, each ID once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KevCatalog {
    /// `catalogVersion` (printable ASCII, at most 64 bytes), for example
    /// `2026.12.01`; `None` if missing or invalid. Untrusted: escape it
    /// before display.
    pub catalog_version: Option<String>,
    /// The date of `dateReleased` (`YYYY-MM-DD`). The field must be a date
    /// or an RFC 3339 date and time such as `2026-12-01T17:03:12.1234Z`
    /// (only the date is kept); `None` if missing or anything else.
    /// It is what the catalog claims, not how fresh the data is: the age
    /// of cached data comes from the cache.
    pub date_released: Option<String>,
    /// Problems that did not reject the catalog, one line per kind with
    /// counts, already escaped and shortened. The command that uses the
    /// catalog (the future `vulns`) prints them, whether the catalog came
    /// from the network or from the cache.
    pub warnings: Vec<String>,
    entries: Vec<KevEntry>,
}

impl KevCatalog {
    /// Reads the JSON catalog in `bytes`. See the module documentation for
    /// what rejects the catalog and what becomes a warning. The lower limit
    /// [`MIN_KEV_ENTRIES`] is checked by `fetch` (with the `net` feature),
    /// not here.
    ///
    /// # Errors
    /// [`Error::KevInvalid`] if the structure of the catalog is damaged or
    /// it exceeds [`MAX_KEV_SIZE`] or [`MAX_KEV_ENTRIES`].
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() as u64 > MAX_KEV_SIZE {
            return Err(invalid(format!("larger than {MAX_KEV_SIZE} bytes")));
        }
        // The parser's default recursion limit stays on.
        let MapOnly(raw) = serde_json::from_slice::<MapOnly<RawCatalog>>(bytes)
            .map_err(|e| invalid(e.to_string()))?;
        let Entries { mut entries, stats } = raw.vulnerabilities;
        let mut warnings = stats.warnings();
        let header = |name: &str, value: Option<Value>, valid: fn(&str) -> bool| match value {
            Some(Value::Str(s)) if s.len() <= MAX_HEADER_LEN && valid(&s) => (Some(s), None),
            _ => (
                None,
                Some(format!("KEV catalog: {name} is missing or invalid")),
            ),
        };
        let (catalog_version, w1) = header("catalogVersion", raw.catalog_version, |s| {
            !s.is_empty() && s.bytes().all(|b| b.is_ascii_graphic())
        });
        let (date_released, w2) = header("dateReleased", raw.date_released, is_timestamp);
        let date_released = date_released.map(|mut d| {
            d.truncate(10);
            d
        });
        warnings.extend(w1.into_iter().chain(w2));
        match raw.count {
            Some(Value::Uint(n)) if n == stats.raw => {}
            Some(Value::Uint(n)) => warnings.push(format!(
                "KEV catalog: count is {n}, but the catalog has {} entries",
                stats.raw
            )),
            _ => warnings.push("KEV catalog: count is missing or invalid".to_owned()),
        }
        let before = entries.len();
        merge_repeated(&mut entries);
        if entries.len() < before {
            warnings.push(format!(
                "KEV catalog: {} entries repeat a CVE ID; they were merged",
                before - entries.len()
            ));
        }
        Ok(Self {
            catalog_version,
            date_released,
            warnings,
            entries,
        })
    }

    /// All entries, sorted by CVE ID.
    pub fn entries(&self) -> &[KevEntry] {
        &self.entries
    }

    /// The entry for `cve_id`, in any letter case; `None` if it is not
    /// listed or is not a CVE ID (see [`normalize_cve_id`]).
    pub fn get(&self, cve_id: &str) -> Option<&KevEntry> {
        let id = normalize_cve_id(cve_id)?;
        let index = (self.entries)
            .binary_search_by(|e| e.cve_id.as_str().cmp(&id))
            .ok()?;
        self.entries.get(index)
    }

    /// Matches the IDs of one vulnerability against the catalog. For an
    /// OSV record pass its `id`, `aliases` and `upstream` IDs, but not
    /// `related`, which lists different vulnerabilities. IDs that are not
    /// CVE IDs (GHSA, RUSTSEC ...) are skipped; CVE IDs match in any letter
    /// case. `None` if no ID is listed.
    pub fn known_exploited<I, S>(&self, ids: I) -> Option<KnownExploited>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut found: Vec<&KevEntry> = (ids.into_iter())
            .filter_map(|id| self.get(id.as_ref()))
            .collect();
        if found.is_empty() {
            return None;
        }
        found.sort_unstable_by(|a, b| a.cve_id.cmp(&b.cve_id));
        found.dedup_by(|a, b| a.cve_id == b.cve_id);
        let any = |r| found.iter().any(|e| e.ransomware == r);
        let ransomware = if any(RansomwareUse::Known) {
            RansomwareUse::Known
        } else if any(RansomwareUse::Unrecognized) {
            RansomwareUse::Unrecognized
        } else {
            RansomwareUse::Unknown
        };
        Some(KnownExploited {
            cve_ids: found.iter().map(|e| e.cve_id.clone()).collect(),
            date_added: found.iter().filter_map(|e| e.date_added.clone()).min(),
            ransomware,
        })
    }
}

/// `id` in upper case if it is a CVE ID: `CVE-`, a four-digit year, `-`
/// and 4 to 19 digits, without a leading zero if there are more than 4, in
/// any letter case and without surrounding whitespace. `None` otherwise.
pub fn normalize_cve_id(id: &str) -> Option<String> {
    if id.len() > 28 || !id.get(..4)?.eq_ignore_ascii_case("CVE-") {
        return None;
    }
    let (year, number) = id.get(4..)?.split_once('-')?;
    let digits = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
    let valid = year.len() == 4
        && digits(year)
        && (4..=19).contains(&number.len())
        && digits(number)
        && (number.len() == 4 || !number.starts_with('0'));
    valid.then(|| format!("CVE-{year}-{number}"))
}

/// Downloads the catalog from [`KEV_URL`], or takes it from the client's
/// cache (24 hours; any age in offline mode). The returned
/// [`crate::net::Fetched`] tells where the data came from, for
/// [`crate::net::cache_warnings`]; its body is emptied to free memory.
///
/// A catalog with fewer than [`MIN_KEV_ENTRIES`] entries is rejected and
/// not stored in the cache.
///
/// A download is compared by CVE ID with the cached copy it would replace.
/// IDs that are gone give a warning in [`KevCatalog::warnings`] with their
/// number and up to 10 of them, however many entries were added. The limit
/// is 0.5 % of the entries of the cached copy, at least 5 and at most 10:
/// - Up to the limit, the download is used and stored. Its missing IDs
///   count towards the limit of later downloads until 30 days pass without
///   an accepted removal; a wait (below) that ends without acceptance
///   starts these 30 days again.
/// - Over the limit, the download is held back: not stored, and returned
///   together with the entries of the cached copy (as
///   [`crate::net::Origin::Cache`]). Entries with the same ID are merged
///   like repeated ones and none is dropped, so there can be up to twice
///   [`MAX_KEV_ENTRIES`].
///
/// The wait ends with a download that is within the limit again, or with
/// one at least [`KEV_REMOVAL_GRACE`] after the first held one that lacks
/// the same IDs or some of them. That one is stored, and the count starts
/// at zero. Other missing IDs are tolerated up to the limit; more of them,
/// another cached copy or a wait of over 30 days start the wait again.
///
/// The missing IDs and the time are kept in a note in the cache; if it
/// cannot be stored, the wait does not end. Without a cache (`--no-cache`)
/// or a usable cached copy, only [`MIN_KEV_ENTRIES`] applies.
///
/// # Errors
/// The errors of [`crate::net::Client::get_checked`], with
/// [`Error::ResponseTooLarge`] above [`MAX_KEV_SIZE`], and
/// [`Error::KevInvalid`] for a damaged catalog or one below
/// [`MIN_KEV_ENTRIES`]. A note that cannot be stored or removed is
/// reported in [`crate::net::Fetched::cache_error`].
#[cfg(feature = "net")]
pub fn fetch(client: &crate::net::Client) -> Result<(KevCatalog, crate::net::Fetched)> {
    use crate::net::{Checked, Origin};

    let usable = |body: &[u8]| {
        let catalog = KevCatalog::from_json_bytes(body)?;
        check_min_entries(&catalog)?;
        Ok(catalog)
    };
    let request = crate::net::Request::get(KEV_URL).with_max_response_size(MAX_KEV_SIZE);
    let cache = client.cache().filter(|_| !client.is_offline());
    let note = cache.and_then(removals::Note::load);
    let ((mut catalog, decision), mut fetched) =
        client.get_checked(&request, |response, previous| {
            let catalog = usable(&response.body)?;
            let old = previous.and_then(|p| Some((usable(&p.body).ok()?, p)));
            let Some((old, previous)) = old else {
                return Ok(Checked::Store((catalog, None)));
            };
            let decision = removals::compare(&catalog, &old, &previous.body, note.as_ref());
            Ok(if decision.holds() {
                let both = removals::combine(old, catalog);
                Checked::KeepCached((both, Some(decision)))
            } else {
                Checked::Store((catalog, Some(decision)))
            })
        })?;
    let cached_age = match fetched.origin {
        Origin::Cache { age, .. } => age,
        Origin::Network => std::time::Duration::ZERO,
    };
    catalog
        .warnings
        .extend(decision.as_ref().and_then(|d| d.warning(cached_age)));
    // The note describes the cached copy: if the download could not be
    // stored, both stay as they were.
    if let Some(cache) = cache.filter(|_| fetched.cache_error.is_none()) {
        let result = match (&decision, fetched.origin) {
            (Some(decision), _) => decision.update_note(cache),
            (None, Origin::Network) => removals::remove_note(cache),
            (None, Origin::Cache { .. }) => Ok(()),
        };
        fetched.cache_error = result.err();
    }
    fetched.response.body = Vec::new();
    Ok((catalog, fetched))
}

/// How long ago a download that lacks many CVE IDs of the cached copy must
/// have been first seen before `fetch` (with the `net` feature) accepts
/// one: 3 days. A real change of the catalog is then used; a damaged or
/// changed file served for a short time is not.
pub const KEV_REMOVAL_GRACE: std::time::Duration = std::time::Duration::from_secs(3 * 24 * 60 * 60);

/// Rejects a catalog with fewer than [`MIN_KEV_ENTRIES`] entries.
#[cfg(any(feature = "net", test))]
fn check_min_entries(catalog: &KevCatalog) -> Result<()> {
    let n = catalog.entries.len();
    if n < MIN_KEV_ENTRIES {
        return Err(invalid(format!(
            "only {n} usable entries, fewer than the {MIN_KEV_ENTRIES} expected"
        )));
    }
    Ok(())
}

fn invalid(message: String) -> Error {
    Error::KevInvalid {
        message: snippet(&message, 300),
    }
}

/// Whether `text` is a calendar date `YYYY-MM-DD` (Gregorian, year 0001 or
/// later).
fn is_date(text: &str) -> bool {
    let part = |r: std::ops::Range<usize>| {
        let s = text.get(r)?;
        s.bytes()
            .all(|b| b.is_ascii_digit())
            .then(|| s.parse::<u32>().ok())?
    };
    let (Some(year), Some(month), Some(day)) = (part(0..4), part(5..7), part(8..10)) else {
        return false;
    };
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => 0,
    };
    let b = text.as_bytes();
    b.len() == 10 && b[4] == b'-' && b[7] == b'-' && year > 0 && (1..=days).contains(&day)
}

/// Whether `text` is a date `YYYY-MM-DD` ([`is_date`]), alone or followed
/// by an RFC 3339 time: `T`, `HH:MM:SS`, optional `.` and 1 to 9 digits,
/// and `Z` or an offset `+HH:MM` / `-HH:MM`.
fn is_timestamp(text: &str) -> bool {
    let Some((date, time)) = text.split_at_checked(10) else {
        return false;
    };
    if !is_date(date) {
        return false;
    }
    if time.is_empty() {
        return true;
    }
    let Some(time) = time.strip_prefix('T') else {
        return false;
    };
    // Two digits at `at`, at most `max`.
    let two = |s: &str, at: usize, max: u32| {
        s.get(at..at + 2)
            .filter(|d| d.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|d| d.parse::<u32>().ok())
            .is_some_and(|n| n <= max)
    };
    let b = time.as_bytes();
    let clock = |s: &str| two(s, 0, 23) && s.as_bytes().get(2) == Some(&b':') && two(s, 3, 59);
    if !(b.len() >= 8 && clock(time) && b[5] == b':' && two(time, 6, 60)) {
        return false;
    }
    let mut rest = &time[8..];
    if let Some(fraction) = rest.strip_prefix('.') {
        let digits = fraction.bytes().take_while(u8::is_ascii_digit).count();
        if !(1..=9).contains(&digits) {
            return false;
        }
        rest = &fraction[digits..];
    }
    match rest.strip_prefix(['+', '-']) {
        Some(offset) => offset.len() == 5 && clock(offset),
        None => rest == "Z",
    }
}

/// Sorts `entries` by CVE ID and merges those with the same one.
fn merge_repeated(entries: &mut Vec<KevEntry>) {
    entries.sort_unstable_by(|a, b| a.cve_id.cmp(&b.cve_id));
    entries.dedup_by(|later, kept| {
        let same = later.cve_id == kept.cve_id;
        if same {
            merge(kept, later);
        }
        same
    });
}

/// Merges `other` into `kept`, an entry with the same CVE ID, so that the
/// result does not depend on their order: known ransomware use wins, the
/// earliest dates and the smallest texts are kept.
fn merge(kept: &mut KevEntry, other: &mut KevEntry) {
    fn min_some(a: &mut Option<String>, b: &mut Option<String>) {
        if b.is_some() && (a.is_none() || b < a) {
            std::mem::swap(a, b);
        }
    }
    min_some(&mut kept.date_added, &mut other.date_added);
    min_some(&mut kept.due_date, &mut other.due_date);
    min_some(&mut kept.vendor_project, &mut other.vendor_project);
    min_some(&mut kept.product, &mut other.product);
    let rank = |r| match r {
        RansomwareUse::Known => 2,
        RansomwareUse::Unrecognized => 1,
        RansomwareUse::Unknown => 0,
    };
    if rank(other.ransomware) > rank(kept.ransomware) {
        kept.ransomware = other.ransomware;
    }
}

/// The top level of the catalog. Unknown fields are skipped; a repeated
/// field is an error.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawCatalog {
    catalog_version: Option<Value>,
    date_released: Option<Value>,
    count: Option<Value>,
    vulnerabilities: Entries,
}

/// One entry as written in the catalog, before it is checked.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawEntry {
    #[serde(rename = "cveID")]
    cve_id: Option<Value>,
    date_added: Option<Value>,
    vendor_project: Option<Value>,
    product: Option<Value>,
    /// `None` only if missing: `null` is [`Value::Null`].
    #[serde(default, deserialize_with = "present")]
    known_ransomware_campaign_use: Option<Value>,
    due_date: Option<Value>,
}

/// Reads a field that is present, also if it is `null`.
fn present<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<Value>, D::Error> {
    Value::deserialize(deserializer).map(Some)
}

/// A field value of any JSON type; only strings and unsigned integers are
/// kept.
enum Value {
    Str(String),
    Uint(u64),
    Null,
    Other,
}

impl Value {
    fn into_string(self) -> Option<String> {
        match self {
            Self::Str(s) => Some(s),
            _ => None,
        }
    }
}

/// Counts of field problems, turned into [`KevCatalog::warnings`].
#[derive(Default)]
struct Stats {
    raw: u64,
    bad_id: (u64, Option<String>),
    bad_added: u64,
    bad_due: u64,
    long_text: u64,
    ransomware: (u64, Option<String>),
}

impl Stats {
    fn warnings(&self) -> Vec<String> {
        let first = |s: &Option<String>| {
            s.as_ref().map_or_else(String::new, |s| {
                format!(" (first: `{}`)", snippet(s, QUOTE_CHARS))
            })
        };
        [
            (self.bad_id.0, "entries without a usable cveID were skipped".to_owned() + &first(&self.bad_id.1)),
            (self.bad_added, "entries have no valid dateAdded".to_owned()),
            (self.bad_due, "entries have an invalid dueDate".to_owned()),
            (self.long_text, format!("entries have a vendorProject or product longer than {MAX_KEV_FIELD_LEN} characters; it was shortened")),
            (self.ransomware.0, "entries have an unrecognized knownRansomwareCampaignUse".to_owned() + &first(&self.ransomware.1)),
        ]
        .into_iter()
        .filter(|(n, _)| *n > 0)
        .map(|(n, text)| format!("KEV catalog: {n} {text}"))
        .collect()
    }

    /// Checks one entry; `None` if its `cveID` is unusable.
    fn check(&mut self, raw: RawEntry) -> Option<KevEntry> {
        let id = raw.cve_id.and_then(Value::into_string);
        let Some(cve_id) = id.as_deref().and_then(|s| normalize_cve_id(s.trim())) else {
            self.bad_id.0 += 1;
            if self.bad_id.1.is_none() {
                self.bad_id.1 = Some(id.unwrap_or_else(|| "(missing)".to_owned()));
            }
            return None;
        };
        let date_added = raw
            .date_added
            .and_then(Value::into_string)
            .filter(|d| is_date(d));
        self.bad_added += u64::from(date_added.is_none());
        let due_date = raw.due_date.map(|d| d.into_string().filter(|d| is_date(d)));
        self.bad_due += u64::from(matches!(due_date, Some(None)));
        let mut long = false;
        let mut text = |value: Option<Value>| {
            let value = value?.into_string()?;
            if value.chars().count() > MAX_KEV_FIELD_LEN {
                long = true;
                // Raw characters: the value is escaped when it is shown.
                let mut cut: String = value.chars().take(MAX_KEV_FIELD_LEN - 1).collect();
                cut.push('\u{2026}');
                return Some(cut);
            }
            Some(value)
        };
        let vendor_project = text(raw.vendor_project);
        let product = text(raw.product);
        self.long_text += u64::from(long);
        let ransomware = match raw.known_ransomware_campaign_use {
            None => RansomwareUse::Unknown,
            Some(value) => {
                let null = matches!(value, Value::Null);
                let value = value.into_string();
                let lower = value.as_deref().map(|v| v.trim().to_ascii_lowercase());
                match lower.as_deref() {
                    Some(v) if v.starts_with("known") => RansomwareUse::Known,
                    Some("unknown") => RansomwareUse::Unknown,
                    _ => {
                        self.ransomware.0 += 1;
                        if self.ransomware.1.is_none() {
                            let kind = if null { "(null)" } else { "(not a string)" };
                            self.ransomware.1 = Some(value.unwrap_or_else(|| kind.to_owned()));
                        }
                        RansomwareUse::Unrecognized
                    }
                }
            }
        };
        Some(KevEntry {
            cve_id,
            date_added,
            vendor_project,
            product,
            ransomware,
            due_date: due_date.flatten(),
        })
    }
}

/// The `vulnerabilities` array, checked and counted entry by entry.
struct Entries {
    entries: Vec<KevEntry>,
    stats: Stats,
}

impl<'de> Deserialize<'de> for Entries {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_seq(EntriesVisitor)
    }
}

struct EntriesVisitor;

impl<'de> Visitor<'de> for EntriesVisitor {
    type Value = Entries;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an array of objects")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Entries, A::Error> {
        let mut entries = Vec::new();
        let mut stats = Stats::default();
        while let Some(MapOnly(raw)) = seq.next_element::<MapOnly<RawEntry>>()? {
            if stats.raw == MAX_KEV_ENTRIES as u64 {
                return Err(de::Error::custom(format!(
                    "more than {MAX_KEV_ENTRIES} entries"
                )));
            }
            stats.raw += 1;
            entries.extend(stats.check(raw));
        }
        Ok(Entries { entries, stats })
    }
}

impl<'de> Deserialize<'de> for Value {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(ValueVisitor)
    }
}

struct ValueVisitor;

impl<'de> Visitor<'de> for ValueVisitor {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("any value")
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Value, E> {
        Ok(Value::Str(v.to_owned()))
    }

    fn visit_string<E: de::Error>(self, v: String) -> Result<Value, E> {
        Ok(Value::Str(v))
    }

    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Value, E> {
        Ok(Value::Uint(v))
    }

    fn visit_i64<E: de::Error>(self, _: i64) -> Result<Value, E> {
        Ok(Value::Other)
    }

    fn visit_f64<E: de::Error>(self, _: f64) -> Result<Value, E> {
        Ok(Value::Other)
    }

    fn visit_bool<E: de::Error>(self, _: bool) -> Result<Value, E> {
        Ok(Value::Other)
    }

    fn visit_unit<E: de::Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        while seq.next_element::<IgnoredAny>()?.is_some() {}
        Ok(Value::Other)
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
        Ok(Value::Other)
    }
}

/// A struct read only from a JSON object: derived implementations also
/// accept an array of the field values, which the catalog format does not
/// allow.
struct MapOnly<T>(T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for MapOnly<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_map(MapOnlyVisitor(std::marker::PhantomData))
    }
}

struct MapOnlyVisitor<T>(std::marker::PhantomData<T>);

impl<'de, T: Deserialize<'de>> Visitor<'de> for MapOnlyVisitor<T> {
    type Value = MapOnly<T>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an object")
    }

    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<MapOnly<T>, A::Error> {
        T::deserialize(MapAccessDeserializer::new(map)).map(MapOnly)
    }
}

#[cfg(test)]
mod tests;
