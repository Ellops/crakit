//! Markdown compliance summary report renderer for CI artifacts and release handoff.

use std::fmt::Write;

use crate::policy::{CheckStatus, EvaluationReport};

/// Renders an [`EvaluationReport`] as a concise Markdown document.
#[must_use]
pub fn render_markdown(report: &EvaluationReport) -> String {
    let mut out = String::new();
    let verdict = if report.passed { "PASS" } else { "FAIL" };
    let _ = writeln!(out, "# CRA Compliance Report — {}", report.product);
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "**Verdict:** {verdict} · **Packages:** {} total ({} external) · **Warnings:** {} · **Failures:** {}",
        report.package_count,
        report.external_count,
        report.warn_count(),
        report.fail_count()
    );
    let _ = writeln!(out);
    let _ = writeln!(out, "## Controls");
    let _ = writeln!(out);
    let _ = writeln!(out, "| Control | Check | Status | Details |");
    let _ = writeln!(out, "| :--- | :--- | :--- | :--- |");
    for c in &report.controls {
        let label = match c.status {
            CheckStatus::Pass => "PASS",
            CheckStatus::Warn => "WARN",
            CheckStatus::Fail => "FAIL",
        };
        let _ = writeln!(
            out,
            "| `{}` | {} | **{}** | {} |",
            c.id,
            c.title,
            label,
            c.detail.replace('|', "\\|")
        );
    }

    if !report.advisories.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(out, "## Matched Advisories");
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "| Advisory | Package | Severity | Mitigated | Justification / Summary |"
        );
        let _ = writeln!(out, "| :--- | :--- | :--- | :--- | :--- |");
        for m in &report.advisories {
            let note = m
                .justification
                .as_deref()
                .unwrap_or(m.summary.as_str())
                .replace('|', "\\|");
            let _ = writeln!(
                out,
                "| `{}` | `{}@{}` | `{:?}` | {} | {} |",
                m.advisory_id,
                m.package,
                m.version,
                m.severity,
                if m.mitigated { "yes" } else { "NO" },
                note
            );
        }
    }

    out
}
