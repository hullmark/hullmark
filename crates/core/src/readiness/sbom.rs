//! What an `sbom` check asks of the content of a file.

use super::repo::{ProblemKind, contains};
use crate::sbom::{MAX_SBOM_SIZE, Sbom};

/// Largest SBOM an `sbom` check reads, in bytes: the default limit of the
/// SBOM reader.
pub const MAX_CHECKED_SBOM_SIZE: u64 = MAX_SBOM_SIZE as u64;

/// Reads an SBOM as `sbom inspect` does. It must list a component.
///
/// `Ok(Some(format))` means that the file is in an SBOM format we recognise
/// but do not read, so its content is not checked.
pub(super) fn examine(bytes: &[u8]) -> Result<Option<&'static str>, ProblemKind> {
    if bytes.trim_ascii().is_empty() {
        return Err(ProblemKind::Empty);
    }
    if let Some(format) = unread_format(bytes) {
        return Ok(Some(format));
    }
    match Sbom::from_json_bytes(bytes) {
        Ok((sbom, _)) if sbom.components.is_empty() => Err(ProblemKind::NoComponents),
        Ok(_) => Ok(None),
        Err(e) => Err(ProblemKind::SbomUnusable(e.to_string())),
    }
}

/// CycloneDX XML by its namespace, SPDX tag-value by its first tag. Other
/// XML (such as a Maven `bom.xml`) and other text is not an SBOM.
fn unread_format(bytes: &[u8]) -> Option<&'static str> {
    let text = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes);
    match text.trim_ascii_start().first()? {
        b'<' => {
            contains(text, b"http://cyclonedx.org/schema/bom/", false).then_some("CycloneDX XML")
        }
        b'{' | b'[' => None,
        // Comment lines may come before the tag.
        _ => text
            .split(|&b| b == b'\n')
            .map(<[u8]>::trim_ascii)
            .find(|line| !line.is_empty() && !line.starts_with(b"#"))?
            .starts_with(b"SPDXVersion:")
            .then_some("SPDX tag-value"),
    }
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
