//! What an `sbom` check asks of the content of a file.

use serde::Deserialize;

use super::repo::{ProblemKind, contains};
use crate::error::Error;
use crate::sbom::{MAX_SBOM_SIZE, Sbom};

/// Largest SBOM an `sbom` check reads, in bytes: the default limit of the
/// SBOM reader.
pub const MAX_CHECKED_SBOM_SIZE: u64 = MAX_SBOM_SIZE as u64;

/// An SBOM format that is recognised but not read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnreadFormat {
    /// CycloneDX XML of any version.
    CycloneDxXml,
    /// CycloneDX JSON of a version other than those the reader supports.
    CycloneDxVersion,
    /// SPDX tag-value.
    SpdxTagValue,
    /// SPDX 3 as JSON-LD.
    Spdx3,
}

/// Reads an SBOM as `sbom inspect` does. It must list a component.
///
/// `Ok(Some(format))` means that the file says it is an SBOM in a format we
/// do not read, so its content is not checked.
pub(super) fn examine(bytes: &[u8]) -> Result<Option<UnreadFormat>, ProblemKind> {
    let bytes = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes);
    if bytes.trim_ascii().is_empty() {
        return Err(ProblemKind::Empty);
    }
    if let Some(format) = unread_text(bytes) {
        return Ok(Some(format));
    }
    match Sbom::from_json_bytes(bytes) {
        Ok((sbom, _)) if sbom.components.is_empty() => Err(ProblemKind::NoComponents),
        Ok(_) => Ok(None),
        // Only a complete JSON document gives this error.
        Err(e @ Error::SbomUnsupported { .. }) => match unread_json(bytes) {
            Some(format) => Ok(Some(format)),
            None => Err(ProblemKind::SbomUnusable(e.to_string())),
        },
        Err(e) => Err(ProblemKind::SbomUnusable(e.to_string())),
    }
}

/// CycloneDX XML by its namespace, SPDX tag-value by its first tag. Other
/// XML (such as a Maven `bom.xml`) and other text is not an SBOM.
fn unread_text(text: &[u8]) -> Option<UnreadFormat> {
    match text.trim_ascii_start().first()? {
        b'<' => contains(text, b"http://cyclonedx.org/schema/bom/", false)
            .then_some(UnreadFormat::CycloneDxXml),
        b'{' | b'[' => None,
        // Comment lines may come before the tag.
        _ => text
            .split(|&b| b == b'\n')
            .map(<[u8]>::trim_ascii)
            .find(|line| !line.is_empty() && !line.starts_with(b"#"))?
            .starts_with(b"SPDXVersion:")
            .then_some(UnreadFormat::SpdxTagValue),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CycloneDx {
    bom_format: String,
    spec_version: String,
}

#[derive(Deserialize)]
struct JsonLd {
    #[serde(rename = "@context")]
    context: String,
}

/// The format a JSON document names, for one that the reader does not
/// support: CycloneDX with a version such as `1.3`, or the SPDX 3 context.
fn unread_json(bytes: &[u8]) -> Option<UnreadFormat> {
    if let Ok(document) = serde_json::from_slice::<CycloneDx>(bytes) {
        let number = |n: &str| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit());
        let version = document.spec_version.split_once('.');
        return (document.bom_format == "CycloneDX"
            && version.is_some_and(|(major, minor)| number(major) && number(minor)))
        .then_some(UnreadFormat::CycloneDxVersion);
    }
    let document: JsonLd = serde_json::from_slice(bytes).ok()?;
    document
        .context
        .starts_with("https://spdx.org/rdf/3.")
        .then_some(UnreadFormat::Spdx3)
}

/// How far a file is from counting: the problem with the lowest number is
/// the one worth fixing first.
pub(super) fn distance(problem: &ProblemKind) -> u8 {
    match problem {
        ProblemKind::NoComponents => 0,
        ProblemKind::TooLarge(_) | ProblemKind::SbomUnusable(_) => 1,
        ProblemKind::Empty => 3,
        _ => 2,
    }
}
