//! EU Cyber Resilience Act (CRA) policy configuration and readiness evaluator.

use std::fs;
use std::path::{Path, PathBuf};

use chrono::NaiveDate;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::lockfile::DependencyGraph;
use crate::vex::{match_advisories, Advisory, AdvisoryMatch, Severity, VexDocument};

/// Errors raised while reading or writing a `crakit.toml` policy file.
#[derive(Debug, Error)]
pub enum PolicyError {
    /// Failed to read or write the policy file.
    #[error("failed to access {path}: {source}")]
    Io {
        /// File path.
        path: PathBuf,
        /// Underlying OS error.
        #[source]
        source: std::io::Error,
    },
    /// Invalid TOML syntax.
    #[error("failed to parse policy {path}: {source}")]
    Toml {
        /// File path.
        path: PathBuf,
        /// TOML error.
        #[source]
        source: toml::de::Error,
    },
}

/// CRA policy configuration loaded from `crakit.toml`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Policy {
    /// Product display name.
    pub product: String,
    /// Product version. Needed only for a workspace whose members have different versions.
    #[serde(default)]
    pub version: Option<String>,
    /// Manufacturer / supplier name placed in SBOMs and manifests.
    #[serde(default)]
    pub supplier: Option<String>,
    /// Coordinated vulnerability disclosure contact (e.g. `security@company.example`).
    #[serde(default)]
    pub security_contact: Option<String>,
    /// Planned end of security support period (`YYYY-MM-DD`, CRA Art. 13(8)).
    #[serde(default)]
    pub support_until: Option<String>,
    /// Require a `SECURITY.md` file in the repository root.
    #[serde(default = "default_true")]
    pub require_security_md: bool,
    /// Require `Cargo.lock` to exist and be parseable (always checked).
    #[serde(default = "default_true")]
    pub require_lockfile: bool,
    /// Require an Ed25519 verifying key or signing policy to be recorded.
    #[serde(default = "default_true")]
    pub require_signed_releases: bool,
    /// Optional hex-encoded Ed25519 public key used for release verification.
    #[serde(default)]
    pub release_pubkey_hex: Option<String>,
    /// Minimum advisory severity that fails the policy gate when unmitigated.
    #[serde(default = "default_fail_severity")]
    pub fail_on_severity: Severity,
    /// License identifiers explicitly denied for workspace crates.
    #[serde(default)]
    pub denied_licenses: Vec<String>,
    /// Optional explicit allowlist for workspace crate licenses (empty = allow all non-denied).
    #[serde(default)]
    pub allowed_licenses: Vec<String>,
}

const fn default_true() -> bool {
    true
}

const fn default_fail_severity() -> Severity {
    Severity::High
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            product: "unnamed-product".to_string(),
            version: None,
            supplier: None,
            security_contact: None,
            support_until: None,
            require_security_md: true,
            require_lockfile: true,
            require_signed_releases: true,
            release_pubkey_hex: None,
            fail_on_severity: Severity::High,
            denied_licenses: vec!["GPL-3.0-only".to_string(), "AGPL-3.0-only".to_string()],
            allowed_licenses: Vec::new(),
        }
    }
}

impl Policy {
    /// Loads a policy from a TOML file.
    ///
    /// # Errors
    /// Returns [`PolicyError`] on I/O or TOML errors.
    pub fn from_file(path: &Path) -> Result<Self, PolicyError> {
        let text = fs::read_to_string(path).map_err(|source| PolicyError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        toml::from_str(&text).map_err(|source| PolicyError::Toml {
            path: path.to_path_buf(),
            source,
        })
    }

    /// Generates a commented starter `crakit.toml` template.
    #[must_use]
    pub fn starter_toml(product: &str, support_until: &str) -> String {
        format!(
            r#"# crakit EU Cyber Resilience Act (CRA) release policy
product = "{product}"
supplier = "Your Company or Name"
security_contact = "security@example.com"
support_until = "{support_until}"

require_security_md = true
require_lockfile = true
require_signed_releases = true
# release_pubkey_hex = "<64-hex-ed25519-verifying-key>"

# Unmitigated advisories at or above this severity fail `crakit check`:
# LOW | MEDIUM | HIGH | CRITICAL
fail_on_severity = "HIGH"

denied_licenses = ["GPL-3.0-only", "AGPL-3.0-only"]
allowed_licenses = []
"#
        )
    }
}

/// Result status for a single compliance control.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum CheckStatus {
    /// Control satisfied.
    Pass,
    /// Advisory warning; does not fail CI exit code.
    Warn,
    /// Mandatory control failed; causes non-zero CI exit code.
    Fail,
}

/// Evaluation result for a single CRA control.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlResult {
    /// Control identifier (e.g. `CRA-13.6`, `CRA-ANNEX-I-SBOM`).
    pub id: String,
    /// Short human-readable title.
    pub title: String,
    /// Evaluation outcome.
    pub status: CheckStatus,
    /// Actionable detail message.
    pub detail: String,
}

/// Complete compliance evaluation report for a project.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvaluationReport {
    /// Product name evaluated.
    pub product: String,
    /// Total locked packages inspected.
    pub package_count: usize,
    /// External dependencies inspected.
    pub external_count: usize,
    /// Individual control outcomes.
    pub controls: Vec<ControlResult>,
    /// Matched advisories (both unmitigated and VEX-mitigated).
    pub advisories: Vec<AdvisoryMatch>,
    /// True when zero controls have status [`CheckStatus::Fail`].
    pub passed: bool,
}

impl EvaluationReport {
    /// Counts how many controls failed.
    #[must_use]
    pub fn fail_count(&self) -> usize {
        self.controls
            .iter()
            .filter(|c| c.status == CheckStatus::Fail)
            .count()
    }

    /// Counts how many controls warned.
    #[must_use]
    pub fn warn_count(&self) -> usize {
        self.controls
            .iter()
            .filter(|c| c.status == CheckStatus::Warn)
            .count()
    }
}

/// Evaluates CRA readiness for a project directory and parsed dependency graph.
#[allow(clippy::too_many_lines)]
#[must_use]
pub fn evaluate_project(
    project_dir: &Path,
    graph: &DependencyGraph,
    policy: &Policy,
    advisories: &[Advisory],
    vex: Option<&VexDocument>,
    today: NaiveDate,
) -> EvaluationReport {
    let mut controls = Vec::new();

    // 1. Lockfile & deterministic SBOM capability.
    controls.push(ControlResult {
        id: "CRA-ANNEX-I-SBOM".to_string(),
        title: "Deterministic SBOM source (Cargo.lock)".to_string(),
        status: CheckStatus::Pass,
        detail: format!(
            "Cargo.lock v{} parsed: {} total packages ({} external)",
            graph.lock_version,
            graph.packages.len(),
            graph.external_count()
        ),
    });

    // 2. Vulnerability disclosure policy / contact (CRA Art. 13(6)).
    let security_md = project_dir.join("SECURITY.md");
    let has_sec_md = security_md.is_file();
    let has_contact = policy
        .security_contact
        .as_deref()
        .is_some_and(|c| !c.trim().is_empty());

    let (sec_status, sec_detail) = if has_sec_md && has_contact {
        (
            CheckStatus::Pass,
            format!(
                "SECURITY.md present; contact {}",
                policy.security_contact.as_deref().unwrap_or("")
            ),
        )
    } else if has_sec_md {
        (
            CheckStatus::Warn,
            "SECURITY.md present; set `security_contact` in crakit.toml for machine-readable output"
                .to_string(),
        )
    } else if policy.require_security_md {
        (
            CheckStatus::Fail,
            "SECURITY.md missing in project root (required by policy for coordinated vulnerability disclosure)"
                .to_string(),
        )
    } else {
        (
            CheckStatus::Warn,
            "SECURITY.md missing (optional under current policy)".to_string(),
        )
    };
    controls.push(ControlResult {
        id: "CRA-13.6".to_string(),
        title: "Coordinated vulnerability disclosure".to_string(),
        status: sec_status,
        detail: sec_detail,
    });

    // 3. Support window end date (CRA Art. 13(8)).
    let (sup_status, sup_detail) = match policy.support_until.as_deref() {
        Some(raw) => match NaiveDate::parse_from_str(raw.trim(), "%Y-%m-%d") {
            Ok(end) if end >= today => (
                CheckStatus::Pass,
                format!("Security updates supported until {end}"),
            ),
            Ok(end) => (
                CheckStatus::Fail,
                format!("Support window expired on {end} (today is {today})"),
            ),
            Err(_) => (
                CheckStatus::Fail,
                format!("Invalid support_until date '{raw}'; expected YYYY-MM-DD"),
            ),
        },
        None => (
            CheckStatus::Warn,
            "No `support_until` date set; declare YYYY-MM-DD in crakit.toml".to_string(),
        ),
    };
    controls.push(ControlResult {
        id: "CRA-13.8".to_string(),
        title: "Declared security support window".to_string(),
        status: sup_status,
        detail: sup_detail,
    });

    // 4. Signed updates / attestation key check (CRA Annex I(2)).
    let (sig_status, sig_detail) = match policy.release_pubkey_hex.as_deref() {
        Some(hex_key) if hex_key.trim().len() == 64 && hex::decode(hex_key.trim()).is_ok() => (
            CheckStatus::Pass,
            format!(
                "Ed25519 release key configured ({}...)",
                &hex_key.trim()[..12]
            ),
        ),
        Some(_) => (
            CheckStatus::Fail,
            "Invalid `release_pubkey_hex` in crakit.toml (expected 64 hex chars)".to_string(),
        ),
        None if policy.require_signed_releases => (
            CheckStatus::Warn,
            "No `release_pubkey_hex` pinned yet; pass --key to `crakit bundle` when releasing"
                .to_string(),
        ),
        None => (
            CheckStatus::Pass,
            "Release signing not required by policy".to_string(),
        ),
    };
    controls.push(ControlResult {
        id: "CRA-ANNEX-I-SIG".to_string(),
        title: "Signed release attestation key".to_string(),
        status: sig_status,
        detail: sig_detail,
    });

    // 5. License policy across local workspace crates (external crate licenses require registry cache).
    let mut bad_licenses = Vec::new();
    let mut unknown_workspace = Vec::new();
    for pkg in graph.packages.iter().filter(|p| p.source.is_local()) {
        match pkg.license.as_deref() {
            Some(lic) => {
                if policy.denied_licenses.iter().any(|d| d == lic) {
                    bad_licenses.push(format!("{}={lic}", pkg.name));
                } else if !policy.allowed_licenses.is_empty()
                    && !policy.allowed_licenses.iter().any(|a| a == lic)
                {
                    bad_licenses.push(format!("{}={lic} (not in allowlist)", pkg.name));
                }
            }
            None => unknown_workspace.push(pkg.name.clone()),
        }
    }
    let (lic_status, lic_detail) = if !bad_licenses.is_empty() {
        (
            CheckStatus::Fail,
            format!("Disallowed workspace licenses: {}", bad_licenses.join(", ")),
        )
    } else if !unknown_workspace.is_empty() {
        (
            CheckStatus::Warn,
            format!(
                "Workspace crates missing `license`: {}",
                unknown_workspace.join(", ")
            ),
        )
    } else {
        (
            CheckStatus::Pass,
            "All local workspace crates declare allowed licenses".to_string(),
        )
    };
    controls.push(ControlResult {
        id: "CRA-LIC".to_string(),
        title: "Workspace license policy".to_string(),
        status: lic_status,
        detail: lic_detail,
    });

    // 6. Known advisories + VEX gate (CRA Annex I(1)).
    let matched = match_advisories(graph, advisories, vex);
    let blocking: Vec<&AdvisoryMatch> = matched
        .iter()
        .filter(|m| !m.mitigated && m.severity >= policy.fail_on_severity)
        .collect();
    let mitigated_count = matched.iter().filter(|m| m.mitigated).count();

    let (vuln_status, vuln_detail) = if !blocking.is_empty() {
        let ids: Vec<String> = blocking
            .iter()
            .map(|m| format!("{} ({}@{})", m.advisory_id, m.package, m.version))
            .collect();
        (
            CheckStatus::Fail,
            format!(
                "{} unmitigated advisories >= {:?}: {}",
                blocking.len(),
                policy.fail_on_severity,
                ids.join(", ")
            ),
        )
    } else if mitigated_count > 0 {
        (
            CheckStatus::Pass,
            format!("0 blocking advisories ({mitigated_count} mitigated via VEX)"),
        )
    } else if advisories.is_empty() {
        (
            CheckStatus::Warn,
            "No offline advisory database provided; run with --advisories osv.json for CVE checks"
                .to_string(),
        )
    } else {
        (
            CheckStatus::Pass,
            format!("0 matching advisories across {} records", advisories.len()),
        )
    };
    controls.push(ControlResult {
        id: "CRA-ANNEX-I-VULN".to_string(),
        title: "Known vulnerability & VEX gate".to_string(),
        status: vuln_status,
        detail: vuln_detail,
    });

    let passed = controls.iter().all(|c| c.status != CheckStatus::Fail);

    EvaluationReport {
        product: policy.product.clone(),
        package_count: graph.packages.len(),
        external_count: graph.external_count(),
        controls,
        advisories: matched,
        passed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expired_support_date_and_missing_security_md_fail() {
        let tmp = tempfile::tempdir().unwrap();
        let lock = r#"
version = 4
[[package]]
name = "demo"
version = "0.1.0"
"#;
        let graph = DependencyGraph::from_lock_str(lock).unwrap();
        let policy = Policy {
            product: "demo".into(),
            support_until: Some("2025-01-01".into()),
            require_security_md: true,
            ..Policy::default()
        };
        let report = evaluate_project(
            tmp.path(),
            &graph,
            &policy,
            &[],
            None,
            NaiveDate::from_ymd_opt(2026, 12, 20).unwrap(),
        );
        assert!(!report.passed);
        assert_eq!(report.fail_count(), 2);
    }

    #[test]
    fn compliant_project_with_security_md_and_future_date_passes() {
        let tmp = tempfile::tempdir().unwrap();
        fs::write(tmp.path().join("SECURITY.md"), "# Security\n").unwrap();
        let lock = r#"
version = 4
[[package]]
name = "demo"
version = "0.1.0"
"#;
        let mut graph = DependencyGraph::from_lock_str(lock).unwrap();
        graph.packages[0].license = Some("MIT".into());
        let policy = Policy {
            product: "demo".into(),
            security_contact: Some("sec@example.com".into()),
            support_until: Some("2028-12-31".into()),
            ..Policy::default()
        };
        let report = evaluate_project(
            tmp.path(),
            &graph,
            &policy,
            &[],
            None,
            NaiveDate::from_ymd_opt(2026, 12, 20).unwrap(),
        );
        assert!(report.passed);
        assert_eq!(report.fail_count(), 0);
    }
}
