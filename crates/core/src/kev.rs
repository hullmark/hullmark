//! The CISA Known Exploited Vulnerabilities (KEV) catalog.
//!
//! [`KevCatalog::from_json_bytes`] reads the JSON catalog and
//! [`KevCatalog::known_exploited`] matches the CVE aliases of a
//! vulnerability against it; neither uses the network. With the `net`
//! feature, [`fetch`] downloads the catalog through the cache of
//! [`crate::net::Client::get_with`].
//!
//! The catalog is untrusted input. It is limited in size
//! ([`MAX_KEV_SIZE`]), number of entries ([`MAX_KEV_ENTRIES`]) and field
//! length ([`MAX_KEV_FIELD_LEN`]); entries are checked as they are read, so
//! the whole array is never held in its raw form. A catalog that repeats a
//! key in an object or a CVE ID, has an invalid CVE ID or date, an unknown
//! `knownRansomwareCampaignUse` value, or a `count` that differs from the
//! number of entries is rejected as a whole: a partly read catalog would
//! silently miss known exploited vulnerabilities. Fields not listed in
//! [`KevEntry`] are ignored.

use std::fmt;

use serde::Deserialize;
use serde::de::value::MapAccessDeserializer;
use serde::de::{self, Deserializer, MapAccess, SeqAccess, Visitor};

use crate::error::{Error, Result};
use crate::text::snippet;

/// Where the catalog is downloaded from.
pub const KEV_URL: &str =
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";

/// Largest accepted catalog, in bytes (16 MiB; the catalog had about
/// 1,500 entries and 1.5 MB in 2026).
pub const MAX_KEV_SIZE: u64 = 16 * 1024 * 1024;

/// Most entries accepted in a catalog.
pub const MAX_KEV_ENTRIES: usize = 50_000;

/// Longest accepted `vendorProject` or `product`, in bytes.
pub const MAX_KEV_FIELD_LEN: usize = 256;

/// Longest accepted CVE ID, in bytes (`CVE-`, a year and up to 19 digits).
const MAX_CVE_ID_LEN: usize = 28;

/// Longest accepted `catalogVersion` or `dateReleased`, in bytes.
const MAX_HEADER_LEN: usize = 64;

/// Longest text from the catalog quoted in an error message.
const MESSAGE_CHARS: usize = 300;

/// Whether CISA knows of ransomware campaigns that use a vulnerability
/// (`knownRansomwareCampaignUse`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RansomwareUse {
    /// `Known`.
    Known,
    /// `Unknown`, or the field is missing.
    Unknown,
}

/// One entry of the catalog, reduced to the fields hullmark uses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KevEntry {
    /// The CVE ID in upper case, for example `CVE-2021-44228`.
    pub cve_id: String,
    /// When the vulnerability was added to the catalog (`YYYY-MM-DD`).
    pub date_added: String,
    /// The vendor or project, as written in the catalog. Untrusted: escape
    /// it before display.
    pub vendor_project: Option<String>,
    /// The product, as written in the catalog. Untrusted: escape it before
    /// display.
    pub product: Option<String>,
    /// Known use in ransomware campaigns.
    pub ransomware: RansomwareUse,
    /// The remediation deadline for US federal agencies (`YYYY-MM-DD`).
    pub due_date: Option<String>,
}

/// The result of matching the aliases of one vulnerability against the
/// catalog with [`KevCatalog::known_exploited`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownExploited {
    /// The matching CVE IDs, sorted, in upper case.
    pub cve_ids: Vec<String>,
    /// The earliest `dateAdded` of the matching entries (`YYYY-MM-DD`).
    pub date_added: String,
    /// [`RansomwareUse::Known`] if any matching entry says so.
    pub ransomware: RansomwareUse,
}

/// The KEV catalog: its version, release time and entries sorted by CVE
/// ID, each ID once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KevCatalog {
    /// `catalogVersion`, for example `2026.12.01`.
    pub catalog_version: String,
    /// `dateReleased`, an ISO 8601 time such as `2026-12-01T17:03:12.123Z`.
    pub date_released: String,
    entries: Vec<KevEntry>,
}

impl KevCatalog {
    /// Reads the JSON catalog in `bytes`. See the module documentation for
    /// what is checked.
    ///
    /// # Errors
    /// [`Error::KevInvalid`] if the catalog is larger than
    /// [`MAX_KEV_SIZE`], is not valid JSON, lacks `catalogVersion`,
    /// `dateReleased`, `count`, `vulnerabilities` or the `cveID` or
    /// `dateAdded` of an entry, or breaks a rule or a limit above.
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() as u64 > MAX_KEV_SIZE {
            return Err(invalid(format!("larger than {MAX_KEV_SIZE} bytes")));
        }
        // The parser's default recursion limit stays on.
        let MapOnly(raw) = serde_json::from_slice::<MapOnly<RawCatalog>>(bytes)
            .map_err(|e| invalid(e.to_string()))?;
        let RawCatalog {
            catalog_version,
            date_released,
            count,
            vulnerabilities: Entries(mut entries),
        } = raw;
        if catalog_version.is_empty() || !is_short_ascii(&catalog_version) {
            return Err(invalid(format!(
                "invalid catalogVersion `{catalog_version}`"
            )));
        }
        if !is_short_ascii(&date_released) || !date_released.get(..10).is_some_and(is_date) {
            return Err(invalid(format!("invalid dateReleased `{date_released}`")));
        }
        if count != entries.len() as u64 {
            return Err(invalid(format!(
                "count is {count}, but the catalog has {} entries",
                entries.len()
            )));
        }
        entries.sort_unstable_by(|a, b| a.cve_id.cmp(&b.cve_id));
        if let Some(pair) = entries.windows(2).find(|p| p[0].cve_id == p[1].cve_id) {
            return Err(invalid(format!("{} is listed twice", pair[0].cve_id)));
        }
        Ok(Self {
            catalog_version,
            date_released,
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

    /// Matches the IDs and aliases of one vulnerability (for example
    /// `GHSA-jfh8-c2jp-5v3q` and `CVE-2021-44228` from OSV) against the
    /// catalog. IDs that are not CVE IDs are skipped; CVE IDs match in any
    /// letter case. `None` if no alias is listed.
    pub fn known_exploited<I, S>(&self, aliases: I) -> Option<KnownExploited>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut found: Vec<&KevEntry> = (aliases.into_iter())
            .filter_map(|alias| self.get(alias.as_ref()))
            .collect();
        found.sort_unstable_by(|a, b| a.cve_id.cmp(&b.cve_id));
        found.dedup_by(|a, b| a.cve_id == b.cve_id);
        let date_added = found.iter().map(|e| &e.date_added).min()?.clone();
        Some(KnownExploited {
            cve_ids: found.iter().map(|e| e.cve_id.clone()).collect(),
            date_added,
            ransomware: found
                .iter()
                .map(|e| e.ransomware)
                .min()
                .unwrap_or(RansomwareUse::Unknown),
        })
    }
}

/// `id` in upper case if it is a CVE ID: `CVE-`, a four-digit year, `-`
/// and 4 to 19 digits, in any letter case and without surrounding
/// whitespace. `None` otherwise.
pub fn normalize_cve_id(id: &str) -> Option<String> {
    if id.len() > MAX_CVE_ID_LEN || !id.get(..4)?.eq_ignore_ascii_case("CVE-") {
        return None;
    }
    let (year, number) = id.get(4..)?.split_once('-')?;
    let digits = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
    let valid =
        year.len() == 4 && digits(year) && (4..=19).contains(&number.len()) && digits(number);
    valid.then(|| format!("CVE-{year}-{number}"))
}

/// Downloads the catalog from [`KEV_URL`], or takes it from the client's
/// cache (24 hours; any age in offline mode). A catalog that cannot be
/// read is not stored in the cache. The returned [`crate::net::Fetched`]
/// tells where the data came from, for [`crate::net::cache_warnings`]; its
/// body is emptied to free memory.
///
/// # Errors
/// The errors of [`crate::net::Client::get_with`], with
/// [`Error::ResponseTooLarge`] above [`MAX_KEV_SIZE`], and
/// [`Error::KevInvalid`] from [`KevCatalog::from_json_bytes`].
#[cfg(feature = "net")]
pub fn fetch(client: &crate::net::Client) -> Result<(KevCatalog, crate::net::Fetched)> {
    let request = crate::net::Request::get(KEV_URL).with_max_response_size(MAX_KEV_SIZE);
    let (catalog, mut fetched) = client.get_with(&request, |response| {
        KevCatalog::from_json_bytes(&response.body)
    })?;
    fetched.response.body = Vec::new();
    Ok((catalog, fetched))
}

fn invalid(message: String) -> Error {
    Error::KevInvalid {
        message: snippet(&message, MESSAGE_CHARS),
    }
}

fn is_short_ascii(text: &str) -> bool {
    text.len() <= MAX_HEADER_LEN && text.bytes().all(|b| b.is_ascii_graphic())
}

/// Whether `text` is `YYYY-MM-DD` with a month of 01 to 12 and a day of 01
/// to 31.
fn is_date(text: &str) -> bool {
    let b = text.as_bytes();
    let num = |r: std::ops::Range<usize>| {
        (b.get(r.clone())
            .is_some_and(|d| d.iter().all(u8::is_ascii_digit)))
        .then(|| text.get(r)?.parse::<u32>().ok())
        .flatten()
    };
    b.len() == 10
        && b[4] == b'-'
        && b[7] == b'-'
        && num(0..4).is_some()
        && num(5..7).is_some_and(|m| (1..=12).contains(&m))
        && num(8..10).is_some_and(|d| (1..=31).contains(&d))
}

/// The top level of the catalog. Unknown fields are skipped; a repeated
/// field is an error.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawCatalog {
    catalog_version: String,
    date_released: String,
    count: u64,
    vulnerabilities: Entries,
}

/// One entry as written in the catalog, before it is checked.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawEntry {
    #[serde(rename = "cveID")]
    cve_id: String,
    date_added: String,
    vendor_project: Option<String>,
    product: Option<String>,
    known_ransomware_campaign_use: Option<String>,
    due_date: Option<String>,
}

impl RawEntry {
    fn check(self) -> std::result::Result<KevEntry, String> {
        let quoted = |s: &str| snippet(s, 40);
        let cve_id = normalize_cve_id(&self.cve_id)
            .ok_or_else(|| format!("invalid cveID `{}`", quoted(&self.cve_id)))?;
        let date = |name: &str, value: String| {
            if is_date(&value) {
                Ok(value)
            } else {
                Err(format!("invalid {name} `{}` for {cve_id}", quoted(&value)))
            }
        };
        let date_added = date("dateAdded", self.date_added)?;
        let due_date = self.due_date.map(|d| date("dueDate", d)).transpose()?;
        let text = |name: &str, value: Option<String>| match value {
            Some(v) if v.len() > MAX_KEV_FIELD_LEN => Err(format!(
                "{name} of {cve_id} is longer than {MAX_KEV_FIELD_LEN} bytes"
            )),
            v => Ok(v),
        };
        let vendor_project = text("vendorProject", self.vendor_project)?;
        let product = text("product", self.product)?;
        let ransomware = match self.known_ransomware_campaign_use.as_deref() {
            Some("Known") => RansomwareUse::Known,
            Some("Unknown") | None => RansomwareUse::Unknown,
            Some(other) => {
                return Err(format!(
                    "invalid knownRansomwareCampaignUse `{}` for {cve_id}",
                    quoted(other)
                ));
            }
        };
        Ok(KevEntry {
            cve_id,
            date_added,
            vendor_project,
            product,
            ransomware,
            due_date,
        })
    }
}

/// The `vulnerabilities` array, checked and counted entry by entry.
struct Entries(Vec<KevEntry>);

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
        while let Some(MapOnly(raw)) = seq.next_element::<MapOnly<RawEntry>>()? {
            if entries.len() == MAX_KEV_ENTRIES {
                return Err(de::Error::custom(format!(
                    "more than {MAX_KEV_ENTRIES} entries"
                )));
            }
            entries.push(raw.check().map_err(de::Error::custom)?);
        }
        Ok(Entries(entries))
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
