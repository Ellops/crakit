//! Offline OSV-compatible advisory matching and OpenVEX-style justification statements.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use semver::{Version, VersionReq};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::lockfile::DependencyGraph;

/// Errors raised while loading advisories or VEX documents.
#[derive(Debug, Error)]
pub enum VexError {
    /// Failed to read JSON file.
    #[error("failed to read {path}: {source}")]
    Io {
        /// File path.
        path: PathBuf,
        /// Underlying OS error.
        #[source]
        source: std::io::Error,
    },
    /// Invalid JSON payload.
    #[error("failed to parse JSON in {path}: {source}")]
    Json {
        /// File path.
        path: PathBuf,
        /// JSON error.
        #[source]
        source: serde_json::Error,
    },
}

/// Severity level assigned to an advisory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Severity {
    /// Informational or low impact.
    Low,
    /// Moderate impact.
    Medium,
    /// High impact; fails default CRA gate unless mitigated by VEX.
    High,
    /// Critical impact; fails default CRA gate unless mitigated by VEX.
    Critical,
}

/// Simplified offline OSV-style advisory entry for a Cargo package.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Advisory {
    /// Advisory identifier (e.g. `RUSTSEC-2024-0001` or `CVE-2025-12345`).
    pub id: String,
    /// Affected crate name.
    pub package: String,
    /// Semver range describing vulnerable versions (e.g. `< 1.0.5`, `>= 0.2.0, < 0.2.4`).
    pub affected_req: String,
    /// Advisory severity.
    pub severity: Severity,
    /// Short summary.
    pub summary: String,
    /// Optional fixed version string.
    #[serde(default)]
    pub fixed_in: Option<String>,
}

/// OpenVEX-compatible status for a vulnerability statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VexStatus {
    /// Vulnerability is known not to affect the product build.
    NotAffected,
    /// Product already includes the fix.
    Fixed,
    /// Product is affected and remediation is required.
    Affected,
    /// Analysis is still in progress.
    UnderInvestigation,
}

/// One VEX statement tied to an advisory ID and optional package name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VexStatement {
    /// Advisory ID (e.g. `RUSTSEC-2024-0001`).
    pub vulnerability: String,
    /// Optional crate name filter.
    #[serde(default)]
    pub package: Option<String>,
    /// Disposition status.
    pub status: VexStatus,
    /// Machine-readable justification (e.g. `vulnerable_code_not_in_execute_path`).
    #[serde(default)]
    pub justification: Option<String>,
    /// Human-readable engineering explanation.
    #[serde(default)]
    pub impact_statement: Option<String>,
}

/// Minimal OpenVEX-style document container.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VexDocument {
    /// Optional document identifier.
    #[serde(default)]
    pub author: Option<String>,
    /// List of vulnerability statements.
    #[serde(default)]
    pub statements: Vec<VexStatement>,
}

impl VexDocument {
    /// Loads a VEX JSON document from disk.
    ///
    /// # Errors
    /// Returns [`VexError`] if reading or parsing fails.
    pub fn from_file(path: &Path) -> Result<Self, VexError> {
        let text = fs::read_to_string(path).map_err(|source| VexError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        serde_json::from_str(&text).map_err(|source| VexError::Json {
            path: path.to_path_buf(),
            source,
        })
    }

    /// Finds the most specific matching statement for `(advisory_id, package)`.
    #[must_use]
    pub fn find_statement(&self, advisory_id: &str, package: &str) -> Option<&VexStatement> {
        self.statements
            .iter()
            .find(|s| s.vulnerability == advisory_id && s.package.as_deref() == Some(package))
            .or_else(|| {
                self.statements
                    .iter()
                    .find(|s| s.vulnerability == advisory_id && s.package.is_none())
            })
    }
}

/// Loads a JSON array of [`Advisory`] records from disk.
///
/// # Errors
/// Returns [`VexError`] if reading or parsing fails.
pub fn load_advisories(path: &Path) -> Result<Vec<Advisory>, VexError> {
    let text = fs::read_to_string(path).map_err(|source| VexError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    serde_json::from_str(&text).map_err(|source| VexError::Json {
        path: path.to_path_buf(),
        source,
    })
}

/// Matched advisory paired with any applicable VEX disposition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdvisoryMatch {
    /// Advisory identifier.
    pub advisory_id: String,
    /// Matched crate name.
    pub package: String,
    /// Matched locked version.
    pub version: String,
    /// Severity level.
    pub severity: Severity,
    /// Summary text.
    pub summary: String,
    /// Applied VEX status, if present.
    pub vex_status: Option<VexStatus>,
    /// Applied justification text, if present.
    pub justification: Option<String>,
    /// True when this match is mitigated (`NotAffected` or `Fixed` with a justification when needed).
    pub mitigated: bool,
}

/// Matches a dependency graph against offline advisories and VEX justifications.
#[must_use]
pub fn match_advisories(
    graph: &DependencyGraph,
    advisories: &[Advisory],
    vex: Option<&VexDocument>,
) -> Vec<AdvisoryMatch> {
    let mut by_pkg: BTreeMap<&str, Vec<&Advisory>> = BTreeMap::new();
    for adv in advisories {
        by_pkg.entry(adv.package.as_str()).or_default().push(adv);
    }

    let mut matches = Vec::new();
    for pkg in &graph.packages {
        let Some(candidates) = by_pkg.get(pkg.name.as_str()) else {
            continue;
        };
        let Ok(ver) = Version::parse(&pkg.version) else {
            continue;
        };
        for adv in candidates {
            let Ok(req) = VersionReq::parse(&adv.affected_req) else {
                continue;
            };
            if !req.matches(&ver) {
                continue;
            }
            let stmt = vex.and_then(|doc| doc.find_statement(&adv.id, &pkg.name));
            let (vex_status, justification, mitigated) = match stmt {
                Some(s) => {
                    let has_reason = s.justification.is_some() || s.impact_statement.is_some();
                    let is_mitigated = match s.status {
                        VexStatus::NotAffected => has_reason,
                        VexStatus::Fixed => true,
                        VexStatus::Affected | VexStatus::UnderInvestigation => false,
                    };
                    let reason = s
                        .justification
                        .clone()
                        .or_else(|| s.impact_statement.clone());
                    (Some(s.status), reason, is_mitigated)
                }
                None => (None, None, false),
            };
            matches.push(AdvisoryMatch {
                advisory_id: adv.id.clone(),
                package: pkg.name.clone(),
                version: pkg.version.clone(),
                severity: adv.severity,
                summary: adv.summary.clone(),
                vex_status,
                justification,
                mitigated,
            });
        }
    }
    matches
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOCK: &str = r#"
version = 4

[[package]]
name = "crypto-demo"
version = "0.3.2"
source = "registry+https://github.com/rust-lang/crates.io-index"
"#;

    #[test]
    fn flags_unmitigated_and_accepts_justified_not_affected() {
        let graph = DependencyGraph::from_lock_str(LOCK).unwrap();
        let adv = vec![Advisory {
            id: "RUSTSEC-2026-0001".into(),
            package: "crypto-demo".into(),
            affected_req: "<0.4.0".into(),
            severity: Severity::High,
            summary: "timing side channel in unused helper".into(),
            fixed_in: Some("0.4.0".into()),
        }];

        let raw = match_advisories(&graph, &adv, None);
        assert_eq!(raw.len(), 1);
        assert!(!raw[0].mitigated);

        let vex_without_reason = VexDocument {
            author: Some("security@example.com".into()),
            statements: vec![VexStatement {
                vulnerability: "RUSTSEC-2026-0001".into(),
                package: Some("crypto-demo".into()),
                status: VexStatus::NotAffected,
                justification: None,
                impact_statement: None,
            }],
        };
        assert!(!match_advisories(&graph, &adv, Some(&vex_without_reason))[0].mitigated);

        let vex_justified = VexDocument {
            author: Some("security@example.com".into()),
            statements: vec![VexStatement {
                vulnerability: "RUSTSEC-2026-0001".into(),
                package: Some("crypto-demo".into()),
                status: VexStatus::NotAffected,
                justification: Some("vulnerable_code_not_in_execute_path".into()),
                impact_statement: None,
            }],
        };
        let out = match_advisories(&graph, &adv, Some(&vex_justified));
        assert!(out[0].mitigated);
        assert_eq!(out[0].vex_status, Some(VexStatus::NotAffected));
    }
}
