//! What an `sbom` check asks of the content of a file.

use serde::Deserialize;

use super::repo::{ProblemKind, contains};
use crate::error::Error;
use crate::sbom::{MAX_SBOM_SIZE, Sbom, names_spdx3};

/// Largest SBOM an `sbom` check reads, in bytes: the default limit of the
/// SBOM reader.
pub const MAX_CHECKED_SBOM_SIZE: u64 = MAX_SBOM_SIZE as u64;

/// How much of an XML file is searched for the root element, in bytes.
const MAX_XML_HEAD: usize = 64 * 1024;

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

/// Reads an SBOM as `sbom inspect` does. It must list a component besides
/// the product and steps of the build.
///
/// `Ok(Some(format))` means that the file says it is an SBOM in a format we
/// do not read, so its content is not checked.
pub(super) fn examine(bytes: &[u8]) -> Result<Option<UnreadFormat>, ProblemKind> {
    let bytes = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes);
    match bytes.trim_ascii_start().first() {
        None => return Err(ProblemKind::Empty),
        Some(b'<') if is_cyclonedx_xml(bytes) => return Ok(Some(UnreadFormat::CycloneDxXml)),
        Some(b'<') => return Err(ProblemKind::OtherXml),
        Some(_) if is_spdx_tag_value(bytes) => return Ok(Some(UnreadFormat::SpdxTagValue)),
        Some(_) => {}
    }
    match Sbom::from_json_bytes(bytes) {
        Ok((sbom, _)) if only_the_product(&sbom) => Err(ProblemKind::NoComponents),
        Ok(_) => Ok(None),
        // Only a complete JSON document gives this error.
        Err(e @ Error::SbomUnsupported { .. }) => match unread_json(bytes) {
            Some(format) => Ok(Some(format)),
            None => Err(ProblemKind::SbomUnusable(e.to_string())),
        },
        Err(Error::SbomUtf16) => Err(ProblemKind::Utf16),
        Err(e @ Error::SbomTooLarge { .. }) => Err(ProblemKind::SbomLimit(e.to_string())),
        Err(e) => Err(ProblemKind::SbomUnusable(e.to_string())),
    }
}

/// Whether the SBOM lists nothing besides the product, which a CycloneDX
/// file can repeat in `components`, Dart packages without their dependencies,
/// Go programs in `node_modules` and steps of the build in GitHub Actions.
fn only_the_product(sbom: &Sbom) -> bool {
    !(sbom.components.iter()).any(|c| sbom.may_be_dependency(c))
}

/// Whether the root element is `bom`, with any prefix, and its start tag
/// names the CycloneDX namespace.
fn is_cyclonedx_xml(text: &[u8]) -> bool {
    let mut text = &text[..text.len().min(MAX_XML_HEAD)];
    loop {
        text = text.trim_ascii_start();
        // Declaration, comments and doctype before the root element.
        let end: &[u8] = if text.starts_with(b"<?") {
            b"?>"
        } else if text.starts_with(b"<!--") {
            b"-->"
        } else if text.starts_with(b"<!") {
            b">"
        } else {
            break;
        };
        let Some(at) = text.windows(end.len()).position(|w| w == end) else {
            return false;
        };
        text = &text[at + end.len()..];
    }
    let tag = text.split(|&b| b == b'>').next().unwrap_or_default();
    let name = tag
        .split(|&b| b.is_ascii_whitespace() || b == b'/')
        .next()
        .unwrap_or_default();
    let local = name
        .strip_prefix(b"<")
        .and_then(|n| n.rsplit(|&b| b == b':').next());
    local == Some(b"bom") && contains(tag, b"http://cyclonedx.org/schema/bom/", false)
}

/// Whether the first tag is `SPDXVersion`. Comment lines may come before it.
fn is_spdx_tag_value(text: &[u8]) -> bool {
    text.split(|&b| b == b'\n')
        .map(<[u8]>::trim_ascii)
        .find(|line| !line.is_empty() && !line.starts_with(b"#"))
        .is_some_and(|line| line.starts_with(b"SPDXVersion:"))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CycloneDx {
    bom_format: String,
    spec_version: String,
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
    names_spdx3(bytes)
        .is_ok_and(|named| named)
        .then_some(UnreadFormat::Spdx3)
}

/// How far a file is from counting: the problem with the lowest number is
/// the one worth fixing first.
pub(super) fn distance(problem: &ProblemKind) -> u8 {
    match problem {
        ProblemKind::NoComponents => 0,
        ProblemKind::TooLarge(_)
        | ProblemKind::SbomLimit(_)
        | ProblemKind::SbomUnusable(_)
        | ProblemKind::Utf16 => 1,
        ProblemKind::Empty => 3,
        ProblemKind::OtherXml => 4,
        _ => 2,
    }
}
