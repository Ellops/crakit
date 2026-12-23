//! Markdown version of the check results.

use std::fmt::Write;

use crate::policy::EvaluationReport;

/// Renders an [`EvaluationReport`] as Markdown.
#[must_use]
pub fn render_markdown(report: &EvaluationReport) -> String {
    let mut out = format!(
        "# CRA readiness report: {}\n\n\
         **Result:** {} on {} · {} packages ({} external) · {} failed · {} warnings\n\n\
         These checks cover what can be read from the project. They are not legal advice \
         or a conformity assessment.\n\n\
         ## Checks\n\n\
         | Check | Regulation (EU) 2024/2847 | Result | Details |\n\
         | :--- | :--- | :--- | :--- |\n",
        report.product,
        if report.passed { "PASS" } else { "FAIL" },
        report.date,
        report.package_count,
        report.external_count,
        report.fail_count(),
        report.warn_count()
    );
    for c in &report.controls {
        let status = format!("{:?}", c.status).to_uppercase();
        let detail = cell(&c.detail);
        let _ = writeln!(
            out,
            "| {} | {} | **{status}** | {detail} |",
            c.title, c.reference
        );
    }

    if !report.advisories.is_empty() {
        out.push_str(
            "\n## Advisories that apply\n\n\
             | Advisory | Package | Severity | Result | Summary | VEX |\n\
             | :--- | :--- | :--- | :--- | :--- | :--- |\n",
        );
        for finding in &report.advisories {
            let a = &finding.advisory;
            let result = if finding.blocking {
                "**FAIL**"
            } else if finding.is_explained() {
                "explained"
            } else {
                "warning"
            };
            let vex = finding.vex.as_ref().map_or("", |v| v.reason.as_str());
            let _ = writeln!(
                out,
                "| {} | {} {} | {} | {result} | {} | {} |",
                cell(&a.id),
                a.package,
                a.version,
                a.rating,
                cell(&a.summary),
                cell(vex)
            );
        }
    }
    out
}

/// Keeps a text inside its table cell.
fn cell(text: &str) -> String {
    text.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .replace('|', "\\|")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_from_advisories_stays_in_its_cell() {
        assert_eq!(cell("a | b\n| c |"), "a \\| b \\| c \\|");
    }
}
