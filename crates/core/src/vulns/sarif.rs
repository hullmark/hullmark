//! SARIF 2.1.0 output for GitHub code scanning and other tools:
//! <https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html>.

use serde_json::{Value, json};

use super::{KevState, Level, Match, REASONS, VulnReport, reason_text};
use crate::osv::SkipReason;
use crate::text::{escape_for_terminal, escape_json_for_terminal};

/// The `$schema` of the log.
pub const SARIF_SCHEMA: &str =
    "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json";

/// The project page, as `tool.driver.informationUri`.
const INFORMATION_URI: &str = "https://github.com/hullmark/hullmark";

/// The key of our readable fingerprint in `partialFingerprints`.
const FINGERPRINT: &str = "hullmark/vulnerability-package/v1";
/// The only key GitHub code scanning matches alerts by. Without it, GitHub
/// derives one from the source line, which is the same for all our results.
const GITHUB_FINGERPRINT: &str = "primaryLocationLineHash";

impl VulnReport {
    /// The report as a SARIF 2.1.0 log, pretty-printed with a final
    /// newline and safe to print to a terminal (see
    /// [`escape_json_for_terminal`]).
    ///
    /// One rule per OSV ID and one result per row; withdrawn records are
    /// left out. `invocations[0].toolExecutionNotifications` warns about
    /// components that were not checked (other than the product the SBOM
    /// describes) and an unavailable KEV catalog. Every result points to
    /// `artifact_uri`, the SBOM file (a relative URI reference, see section
    /// 3.4.3 of the specification).
    /// The level is `error` for critical, high and known exploited
    /// records, `warning` for medium and unknown, `note` for low and none.
    /// GitHub's `security-severity` property carries the CVSS v3 score.
    /// `partialFingerprints` holds the ID and the package URL, so a result
    /// keeps its identity between runs. In message texts, control characters
    /// and `\`, `[` and `]` are escaped (section 3.11.5), so text from OSV
    /// cannot form links or break lines.
    pub fn to_sarif(&self, artifact_uri: &str) -> String {
        let shown: Vec<&Match> = (self.findings.iter())
            .filter(|m| m.withdrawn.is_none())
            .collect();
        let mut ids: Vec<&str> = shown.iter().map(|m| m.id.as_str()).collect();
        ids.sort_unstable();
        ids.dedup();
        let rules: Vec<Value> = (ids.iter())
            .filter_map(|id| shown.iter().find(|m| m.id == *id))
            .map(|m| rule(m))
            .collect();
        let results: Vec<Value> = (shown.iter())
            .map(|m| {
                let index = ids.binary_search(&m.id.as_str()).unwrap_or_default();
                result(m, index, artifact_uri)
            })
            .collect();
        let log = json!({
            "$schema": SARIF_SCHEMA,
            "version": "2.1.0",
            "runs": [{
                "tool": {"driver": {
                    "name": "hullmark",
                    "version": crate::VERSION,
                    "informationUri": INFORMATION_URI,
                    "rules": rules,
                }},
                "invocations": [{
                    "executionSuccessful": true,
                    "toolExecutionNotifications": notifications(self),
                }],
                "results": results,
            }],
        });
        // Serialising a `Value` cannot fail.
        let text = serde_json::to_string_pretty(&log).unwrap_or_default();
        let mut out = escape_json_for_terminal(&text);
        out.push('\n');
        out
    }
}

/// Warnings for `invocations[0].toolExecutionNotifications`: how many
/// components were checked, how many were not and why (in a fixed order),
/// and an unavailable KEV catalog.
fn notifications(report: &VulnReport) -> Vec<Value> {
    let t = &report.summary;
    let mut texts = Vec::new();
    // The product itself is expected not to be checked; alone it is no
    // reason for a warning.
    let skipped = (report.not_checked.iter()).any(|n| n.reason != SkipReason::Product);
    if t.checked == 0 || skipped {
        texts.push(format!(
            "{} of {} components checked",
            t.checked, t.components
        ));
    }
    for reason in REASONS.into_iter().filter(|r| *r != SkipReason::Product) {
        let n = (report.not_checked.iter())
            .filter(|c| c.reason == reason)
            .count();
        if n > 0 {
            let s = if n == 1 { "" } else { "s" };
            texts.push(format!(
                "{n} component{s} not checked: {}",
                reason_text(reason)
            ));
        }
    }
    if let Some(error) = &report.kev.error {
        texts.push(format!("CISA KEV flags unavailable: {error}"));
    }
    (texts.iter())
        .map(|t| json!({"level": "warning", "message": {"text": message_text(t)}}))
        .collect()
}

fn rule(m: &Match) -> Value {
    let summary = m.summary.as_deref().unwrap_or(&m.id);
    let mut properties = json!({"tags": ["security", "vulnerability"]});
    if let Some(score) = m.severity.score_text() {
        properties["security-severity"] = Value::String(score);
    }
    json!({
        "id": m.id,
        "shortDescription": {"text": message_text(summary)},
        "helpUri": format!("https://osv.dev/vulnerability/{}", m.id),
        "help": {"text": message_text(&help(m))},
        "defaultConfiguration": {"level": level(m)},
        "properties": properties,
    })
}

fn help(m: &Match) -> String {
    let mut text = format!("{} (OSV)", m.id);
    if !m.aliases.is_empty() {
        text.push_str(&format!(", also known as {}", m.aliases.join(", ")));
    }
    match &m.severity.vector {
        Some(vector) => text.push_str(&format!(". Severity: {vector}.")),
        None => text.push_str(". Severity: unknown."),
    }
    text
}

fn result(m: &Match, rule_index: usize, artifact_uri: &str) -> Value {
    let mut text = format!(
        "{} is affected by {}",
        m.purl,
        m.summary
            .as_deref()
            .map_or(m.id.clone(), |s| format!("{}: {s}", m.id))
    );
    if !m.fixed_versions.is_empty() {
        text.push_str(&format!(". Fixed in: {}", m.fixed_versions.join(", ")));
    }
    if m.known_exploited.status == KevState::Listed {
        text.push_str(". Known exploited (CISA KEV)");
    }
    let fingerprint = format!("{}:{}", m.id, m.purl);
    json!({
        "ruleId": m.id,
        "ruleIndex": rule_index,
        "level": level(m),
        "message": {"text": message_text(&text)},
        // GitHub documents all four region properties as required; the
        // finding is about the whole file.
        "locations": [{"physicalLocation": {
            "artifactLocation": {"uri": artifact_uri},
            "region": {"startLine": 1, "startColumn": 1, "endLine": 1, "endColumn": 1},
        }}],
        "partialFingerprints": {
            GITHUB_FINGERPRINT: format!("{:016x}", fnv1a(&fingerprint)),
            FINGERPRINT: fingerprint,
        },
    })
}

/// 64-bit FNV-1a: short and the same in every build. It only tells results
/// apart, so it need not resist forged input.
pub(super) fn fnv1a(text: &str) -> u64 {
    text.bytes().fold(0xcbf2_9ce4_8422_2325, |hash, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
    })
}

fn level(m: &Match) -> &'static str {
    if m.known_exploited.status == KevState::Listed {
        return "error";
    }
    match m.severity.level {
        Level::Critical | Level::High => "error",
        Level::Medium | Level::Unknown => "warning",
        Level::Low | Level::None => "note",
    }
}

/// `text` with control and invisible characters escaped (see
/// [`escape_for_terminal`]), then `\`, `[` and `]` escaped, as SARIF
/// message strings require for literal brackets.
fn message_text(text: &str) -> String {
    let text = escape_for_terminal(text);
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if matches!(c, '\\' | '[' | ']') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}
