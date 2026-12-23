//! Whether a download of the catalog replaces the cached copy, decided by
//! the CVE IDs it no longer has. The policy is described at
//! [`fetch`](super::fetch).

use std::collections::BTreeSet;
use std::time::Duration;

use super::{KEV_REMOVAL_GRACE, KevCatalog, MAX_KEV_ENTRIES, merge_repeated, normalize_cve_id};
use crate::error::Result;
use crate::net::cache::sha256_hex;
use crate::net::{Cache, format_age};

/// Name of the cache note.
const NOTE: &str = "kev-removed";

/// Largest accepted note, in bytes: room for twice [`MAX_KEV_ENTRIES`] IDs
/// of at most 28 characters.
const MAX_NOTE_SIZE: u64 = 64 * MAX_KEV_ENTRIES as u64;

/// A note older than this is ignored (30 days).
const NOTE_LIFETIME: Duration = Duration::from_secs(30 * 24 * 60 * 60);

/// Largest [`limit`], and most CVE IDs listed in a warning, so that a
/// removal accepted at once is always listed in full.
const MAX_LIMIT: usize = 10;

/// Most CVE IDs that may disappear from a cached copy with `entries`
/// entries without the download being held back: 0.5 %, at least 5 and at
/// most [`MAX_LIMIT`]. The upper bound matters because made-up entries can
/// inflate the cached copy.
fn limit(entries: usize) -> usize {
    (entries / 200).clamp(5, MAX_LIMIT)
}

/// The cache note about missing CVE IDs. Its age is the time since a held
/// download was first seen or, if none is held, since the last accepted
/// removal.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Note {
    /// While a download is held back: the SHA-256 of the cached response
    /// body it was compared with, in lowercase hex.
    held: Option<String>,
    /// The IDs missing from the held download, and those that accepted
    /// downloads removed before it.
    ids: BTreeSet<String>,
}

impl Note {
    const MAGIC: &'static str = "hullmark-kev-removed 1\n";

    /// The note in `cache` and its age; `None` if there is no usable one.
    pub(super) fn load(cache: &Cache) -> Option<(Self, Duration)> {
        let (body, age) = cache.load_note(NOTE, MAX_NOTE_SIZE).ok().flatten()?;
        let note = Self::decode(&body)?;
        (age <= NOTE_LIFETIME).then_some((note, age))
    }

    fn encode(&self) -> Vec<u8> {
        let held = self.held.as_deref().unwrap_or("-");
        let mut text = format!("{}held {held}\n", Self::MAGIC);
        for id in &self.ids {
            text.push_str(id);
            text.push('\n');
        }
        text.into_bytes()
    }

    /// Parses a note written by [`Note::encode`]; `None` if anything is
    /// off.
    fn decode(bytes: &[u8]) -> Option<Self> {
        let text = std::str::from_utf8(bytes).ok()?.strip_prefix(Self::MAGIC)?;
        let mut lines = text.strip_suffix('\n')?.split('\n');
        let held = match lines.next()?.strip_prefix("held ")? {
            "-" => None,
            hex if hex.len() == 64
                && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) =>
            {
                Some(hex.to_owned())
            }
            _ => return None,
        };
        let ids = lines
            .map(|line| normalize_cve_id(line).filter(|id| id == line))
            .collect::<Option<BTreeSet<_>>>()?;
        (!ids.is_empty()).then_some(Self { held, ids })
    }
}

/// What happens to a download.
#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    Accept,
    /// Accepted because it was first seen this long ago.
    AcceptAfter(Duration),
    /// Held back; first seen this long ago, or just now.
    Hold(Option<Duration>),
}

/// What happens to the note.
#[derive(Debug, PartialEq, Eq)]
enum NoteChange {
    Keep,
    Remove,
    Store(Note),
}

/// The result of [`compare`].
#[derive(Debug)]
pub(super) struct Decision {
    verdict: Verdict,
    note: NoteChange,
    /// IDs in the cached copy that the download lacks, sorted.
    gone: Vec<String>,
    /// How many other IDs accepted downloads removed before.
    earlier: usize,
    limit: usize,
}

/// Compares the download `new` with the cached copy `old`, whose response
/// body is `old_body`.
pub(super) fn compare(
    new: &KevCatalog,
    old: &KevCatalog,
    old_body: &[u8],
    note: Option<&(Note, Duration)>,
) -> Decision {
    let gone: Vec<String> = (old.entries.iter())
        .filter(|e| new.get(&e.cve_id).is_none())
        .map(|e| e.cve_id.clone())
        .collect();
    let mut missing: BTreeSet<String> = (note.iter())
        .flat_map(|(note, _)| &note.ids)
        .filter(|id| old.get(id).is_none() && new.get(id).is_none())
        .cloned()
        .collect();
    let earlier = missing.len();
    missing.extend(gone.iter().cloned());
    let limit = limit(old.entries.len());

    let (verdict, note) = if gone.is_empty() || missing.len() <= limit {
        let holding = note.is_some_and(|(note, _)| note.held.is_some());
        let change = if missing.is_empty() {
            NoteChange::Remove
        } else if gone.is_empty() && !holding {
            // Storing it again would restart its lifetime.
            NoteChange::Keep
        } else {
            NoteChange::Store(Note {
                held: None,
                ids: missing,
            })
        };
        (Verdict::Accept, change)
    } else {
        let digest = sha256_hex(old_body);
        let seen = note
            .filter(|(note, _)| {
                note.held.as_ref() == Some(&digest)
                    && missing.difference(&note.ids).count() <= limit
            })
            .map(|(_, age)| *age);
        match seen {
            Some(age) if age >= KEV_REMOVAL_GRACE => {
                (Verdict::AcceptAfter(age), NoteChange::Remove)
            }
            Some(age) => (Verdict::Hold(Some(age)), NoteChange::Keep),
            None => {
                let note = Note {
                    held: Some(digest),
                    ids: missing,
                };
                (Verdict::Hold(None), NoteChange::Store(note))
            }
        }
    };
    Decision {
        verdict,
        note,
        gone,
        earlier,
        limit,
    }
}

/// The entries of the cached copy `old` and of the held download `new`
/// together, with the version and date of `old` and the warnings of both.
/// Entries with the same CVE ID are merged like repeated ones in a single
/// catalog.
///
/// Nothing is dropped, so the result can have up to twice
/// [`MAX_KEV_ENTRIES`] entries: with any cut, made-up entries in both
/// catalogs could push out real ones.
pub(super) fn combine(mut old: KevCatalog, new: KevCatalog) -> KevCatalog {
    for warning in new.warnings {
        if !old.warnings.contains(&warning) {
            old.warnings.push(warning);
        }
    }
    old.entries.extend(new.entries);
    merge_repeated(&mut old.entries);
    old
}

impl Decision {
    /// Whether the download is held back: used only together with the
    /// cached copy (see [`combine`]), and not stored.
    pub(super) fn holds(&self) -> bool {
        matches!(self.verdict, Verdict::Hold(_))
    }

    /// The warning to show, if any; `cached_age` is the age of the cached
    /// copy if that is used.
    pub(super) fn warning(&self, cached_age: Duration) -> Option<String> {
        let n = self.gone.len();
        if n == 0 {
            return None;
        }
        let ids = if n == 1 { "CVE ID" } else { "CVE IDs" };
        let mut list = self.gone[..n.min(MAX_LIMIT)].join(", ");
        if n > MAX_LIMIT {
            list.push_str(&format!(" and {} more", n - MAX_LIMIT));
        }
        let lacks =
            format!("KEV catalog: the download lacks {n} {ids} of the cached copy ({list})");
        Some(match self.verdict {
            Verdict::Accept => format!("{lacks}; it was accepted"),
            Verdict::AcceptAfter(age) => format!(
                "{lacks}; it was accepted because such a download was first seen {} ago",
                format_age(age)
            ),
            Verdict::Hold(seen) => {
                let earlier = match self.earlier {
                    0 => String::new(),
                    n => format!(", after {n} removed by earlier downloads"),
                };
                let seen = seen.map_or("just now".to_owned(), |a| format!("{} ago", format_age(a)));
                format!(
                    "{lacks}{earlier}; more than {} are not accepted at once, so the download is \
                     used together with the cached copy, which is {} old, until downloads have \
                     lacked them for {} (first seen {seen}); if hullmark runs less often than \
                     every {}, clear its cache instead",
                    self.limit,
                    format_age(cached_age),
                    format_age(KEV_REMOVAL_GRACE),
                    format_age(NOTE_LIFETIME)
                )
            }
        })
    }

    /// Updates the note in `cache`.
    pub(super) fn update_note(&self, cache: &Cache) -> Result<()> {
        match &self.note {
            NoteChange::Keep => Ok(()),
            NoteChange::Remove => remove_note(cache),
            NoteChange::Store(note) => cache.store_note(NOTE, &note.encode()),
        }
    }
}

/// Removes the note from `cache`, if there is one.
pub(super) fn remove_note(cache: &Cache) -> Result<()> {
    cache.remove_note(NOTE)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_limit_is_half_a_percent_between_5_and_10() {
        let cases = [
            (1000, 5),
            (1199, 5),
            (1200, 6),
            (1500, 7),
            (1999, 9),
            (2000, 10),
            (50_000, 10),
        ];
        for (entries, expected) in cases {
            assert_eq!(limit(entries), expected, "{entries}");
        }
    }

    #[test]
    fn notes_round_trip_and_reject_anything_else() {
        let ids = ["CVE-2020-0001", "CVE-2021-44228"].map(String::from);
        let digest = "0123456789abcdef".repeat(4);
        for held in [None, Some(digest)] {
            let note = Note {
                held,
                ids: ids.clone().into(),
            };
            let bytes = note.encode();
            assert_eq!(Note::decode(&bytes), Some(note));
            let text = String::from_utf8(bytes).unwrap();
            let bad = [
                text.replace("removed 1", "removed 2"),
                text.replace("held ", "held x"),
                text.replace("held ", "Held "),
                text.replace("CVE-2020", "cve-2020"),
                text.replace("CVE-2020-0001", ""),
                text.replace("CVE-2020-0001", "GHSA-jfh8-c2jp-5v3q"),
                text.trim_end().to_owned(),
                format!("{text}\n"),
                text.split("CVE").next().unwrap().to_owned(),
            ];
            for bad in bad {
                assert_eq!(Note::decode(bad.as_bytes()), None, "{bad:?}");
            }
        }
        assert_eq!(Note::decode(b"\xff"), None);
    }

    #[test]
    fn the_largest_note_can_be_read_back() {
        let ids = (0..MAX_KEV_ENTRIES + limit(MAX_KEV_ENTRIES))
            .map(|i| format!("CVE-2020-{}", 1_000_000_000_000_000_000 + i as u64))
            .collect();
        let note = Note {
            held: Some("0".repeat(64)),
            ids,
        };
        let bytes = note.encode();
        assert!(bytes.len() as u64 <= MAX_NOTE_SIZE);
        assert_eq!(Note::decode(&bytes), Some(note));
    }

    fn catalog(version: &str, entries: &[&str]) -> KevCatalog {
        let text = format!(
            r#"{{"catalogVersion":"{version}","dateReleased":"2026-12-01","count":{},"vulnerabilities":[{}]}}"#,
            entries.len(),
            entries.join(",")
        );
        KevCatalog::from_json_bytes(text.as_bytes()).unwrap()
    }

    fn ids(catalog: &KevCatalog) -> Vec<&str> {
        catalog.entries.iter().map(|e| e.cve_id.as_str()).collect()
    }

    #[test]
    fn combined_catalogs_merge_entries_with_the_same_id() {
        let known = r#"{"cveID":"CVE-2020-0002","dateAdded":"2021-02-02","knownRansomwareCampaignUse":"Known"}"#;
        let early = r#"{"cveID":"CVE-2020-0002","dateAdded":"2021-01-01","dueDate":"soon"}"#;
        let first = r#"{"cveID":"CVE-2020-0001","dateAdded":"2021-01-01"}"#;
        let last = r#"{"cveID":"CVE-2020-0003","dateAdded":"2021-01-01"}"#;
        for (a, b) in [
            ([first, known], [early, last]),
            ([first, early], [known, last]),
        ] {
            let both = combine(catalog("old", &a), catalog("new", &b));
            assert_eq!(both.catalog_version.as_deref(), Some("old"));
            assert_eq!(
                ids(&both),
                ["CVE-2020-0001", "CVE-2020-0002", "CVE-2020-0003"]
            );
            let entry = both.get("CVE-2020-0002").unwrap();
            assert_eq!(entry.date_added.as_deref(), Some("2021-01-01"));
            assert_eq!(entry.ransomware, crate::kev::RansomwareUse::Known);
            assert_eq!(
                both.warnings,
                ["KEV catalog: 1 entries have an invalid dueDate"]
            );
        }
    }
    #[test]
    fn a_warning_of_both_combined_catalogs_is_given_once() {
        let soon = r#"{"cveID":"CVE-2020-0001","dateAdded":"2021-01-01","dueDate":"soon"}"#;
        let undated = r#"{"cveID":"CVE-2020-0002"}"#;
        let both = combine(catalog("1", &[soon]), catalog("1", &[soon, undated]));
        assert_eq!(
            both.warnings,
            [
                "KEV catalog: 1 entries have an invalid dueDate",
                "KEV catalog: 1 entries have no valid dateAdded"
            ]
        );
    }
}
