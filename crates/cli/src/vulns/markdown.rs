//! `hullmark vulns --format markdown`.

use std::fmt::Write as _;

use hullmark_core::vulns::VulnReport;
use hullmark_core::{escape_for_markdown, escape_for_markdown_prose};

use super::{
    NotCheckedGroup, aliases, count_suffix, id_cell, kev_cell, more, names_and_versions,
    not_checked_groups, severity_cell,
};

/// The report as Markdown. Every text is escaped with
/// [`escape_for_markdown`], so text from OSV or the SBOM cannot add
/// links, HTML, emphasis, table cells or lines. The only links point to
/// `https://osv.dev/vulnerability/<ID>`; IDs are checked by the OSV parser
/// to hold only letters, digits and `-._:`. Reference URLs from OSV are
/// not rendered (they are in the JSON output). The warnings about the SBOM
/// can hold URLs, and names and paths from the project;
/// [`escape_for_markdown_prose`] puts what GitHub would link or notify in
/// code spans.
pub(super) fn markdown(report: &VulnReport) -> String {
    let md = escape_for_markdown;
    let mut out = String::from("## Known vulnerabilities\n\n");
    if let Some(error) = &report.kev.error {
        let _ = writeln!(out, "> **CISA KEV flags unavailable:** {}\n", md(error));
    }
    for warning in &report.sbom_warnings {
        let _ = writeln!(
            out,
            "> **Warning:** {}\n",
            escape_for_markdown_prose(warning)
        );
    }
    if report.findings.is_empty() {
        if report.summary.checked > 0 {
            out.push_str("No known vulnerabilities in the checked components.\n");
        }
    } else {
        out.push_str(
            "| Component | Version | Vulnerability | Aliases | Severity | KEV | Fixed in |\n",
        );
        out.push_str("|---|---|---|---|---|---|---|\n");
        for m in &report.findings {
            let (names, versions) = names_and_versions(m);
            let (aliases, more_aliases) = aliases(m);
            let join = |items: Vec<&str>| {
                let items: Vec<String> = items.into_iter().map(md).collect();
                if items.is_empty() {
                    "\\-".to_owned()
                } else {
                    items.join(", ")
                }
            };
            let link = format!(
                "[{}](https://osv.dev/vulnerability/{})",
                md(&id_cell(m)),
                m.id
            );
            let _ = writeln!(
                out,
                "| {} | {} | {link} | {}{} | {} | {} | {} |",
                join(names),
                join(versions.iter().map(String::as_str).collect()),
                join(aliases),
                md(&more_aliases),
                md(&severity_cell(m)),
                kev_cell(m).replace('?', "\\?"),
                join(m.fixed_versions.iter().map(String::as_str).collect()),
            );
        }
        let mut summaries: Vec<(&str, &str)> = (report.findings.iter())
            .filter_map(|m| Some((m.id.as_str(), m.summary.as_deref()?)))
            .collect();
        summaries.sort_unstable();
        summaries.dedup();
        if !summaries.is_empty() {
            out.push_str("\n### Summaries\n\n");
            for (id, summary) in summaries {
                let _ = writeln!(out, "- {}: {}", md(id), md(summary));
            }
        }
    }
    let groups = not_checked_groups(report);
    if !groups.is_empty() {
        out.push_str("\n### Not checked\n\n");
    }
    for NotCheckedGroup {
        reason,
        shown,
        rest,
    } in groups
    {
        for (label, count) in shown {
            let line = format!("{label}{}", count_suffix(count));
            let _ = writeln!(out, "- {} \\- {}", md(&line), md(reason));
        }
        if rest > 0 {
            let _ = writeln!(
                out,
                "- {} \\- {} \\(`--format json` lists all\\)",
                more(rest),
                md(reason)
            );
        }
    }
    let _ = writeln!(out, "\n**Summary:** {}", md(&report.summary_line()));
    out.push_str(
        "\n_Made with Hullmark from OSV and the CISA KEV catalog. It helps you prepare; it is not legal advice or a certification._\n",
    );
    out
}
