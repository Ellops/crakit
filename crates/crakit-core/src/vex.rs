//! [OpenVEX](https://github.com/openvex/spec) documents: why a known vulnerability does not
//! affect a product.
//!
//! A statement counts only if it names this product (or the crate itself) and gives a
//! reason.

use std::fs;
use std::path::{Path, PathBuf};

use chrono::{DateTime, FixedOffset};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::advisory::AdvisoryMatch;
use crate::lockfile::DependencyGraph;

/// Errors raised while loading an OpenVEX document.
#[derive(Debug, Error)]
pub enum VexError {
    /// Failed to read the file.
    #[error("failed to read {path}: {source}")]
    Io {
        /// File path.
        path: PathBuf,
        /// Underlying OS error.
        #[source]
        source: std::io::Error,
    },
    /// The file is not an OpenVEX document.
    #[error("{path} is not an OpenVEX document: {source}")]
    Json {
        /// File path.
        path: PathBuf,
        /// JSON error.
        #[source]
        source: serde_json::Error,
    },
    /// The document breaks a rule of the specification.
    #[error("{path}: {problem}")]
    Invalid {
        /// File path.
        path: PathBuf,
        /// What is wrong.
        problem: String,
    },
}

/// Status of a vulnerability in a product.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VexStatus {
    /// The product is not affected.
    NotAffected,
    /// The product contains a fix.
    Fixed,
    /// The product is affected.
    Affected,
    /// Not known yet.
    UnderInvestigation,
}

/// The reasons that OpenVEX allows for `not_affected`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(missing_docs)] // the names are the specification's
pub enum Justification {
    ComponentNotPresent,
    VulnerableCodeNotPresent,
    VulnerableCodeNotInExecutePath,
    VulnerableCodeCannotBeControlledByAdversary,
    InlineMitigationsAlreadyExist,
}

/// The statement that applies to an advisory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VexAnswer {
    /// Status given by the statement.
    pub status: VexStatus,
    /// Justification, explanation, or why the statement was not accepted.
    pub reason: String,
    /// True when the advisory needs no further action.
    pub accepted: bool,
}

/// A checked OpenVEX document.
#[derive(Debug, Clone)]
pub struct VexDocument {
    statements: Vec<Statement>,
}

#[derive(Debug, Clone)]
struct Statement {
    ids: Vec<String>,
    products: Vec<RawProduct>,
    status: VexStatus,
    reason: Option<String>,
    time: DateTime<FixedOffset>,
}

#[derive(Debug, Deserialize)]
struct RawDocument {
    #[serde(rename = "@context")]
    context: String,
    timestamp: DateTime<FixedOffset>,
    statements: Vec<RawStatement>,
}

#[derive(Debug, Deserialize)]
struct RawStatement {
    vulnerability: RawVulnerability,
    #[serde(default)]
    products: Vec<RawProduct>,
    status: VexStatus,
    justification: Option<Justification>,
    impact_statement: Option<String>,
    status_notes: Option<String>,
    timestamp: Option<DateTime<FixedOffset>>,
}

#[derive(Debug, Deserialize)]
struct RawVulnerability {
    name: String,
    #[serde(default)]
    aliases: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct RawProduct {
    #[serde(flatten)]
    component: RawComponent,
    #[serde(default)]
    subcomponents: Vec<RawComponent>,
}

#[derive(Debug, Clone, Deserialize)]
struct RawComponent {
    #[serde(rename = "@id")]
    id: Option<String>,
    identifiers: Option<RawIdentifiers>,
}

#[derive(Debug, Clone, Deserialize)]
struct RawIdentifiers {
    purl: Option<String>,
}

impl RawComponent {
    /// True if one of its package URLs is `name`, at `version` if the URL has a version.
    fn is(&self, name: &str, version: Option<&str>) -> bool {
        let purl = self.identifiers.as_ref().and_then(|i| i.purl.as_ref());
        self.id.iter().chain(purl).any(|purl| {
            let Some(rest) = purl
                .strip_prefix("pkg:cargo/")
                .or_else(|| purl.strip_prefix("pkg:generic/"))
            else {
                return false;
            };
            let rest = rest.split(['?', '#']).next().unwrap_or(rest);
            let (have, at) = match rest.split_once('@') {
                Some((have, at)) => (have, Some(at.replace("%2B", "+").replace("%2b", "+"))),
                None => (rest, None),
            };
            have == name && (at.is_none() || at.as_deref() == version)
        })
    }
}

impl RawProduct {
    /// A statement can be about the crate itself, or about this product and the crate as
    /// one of its subcomponents. Without subcomponents it covers the whole product.
    fn covers(&self, graph: &DependencyGraph, found: &AdvisoryMatch) -> bool {
        if self.component.is(&found.package, Some(&found.version)) {
            return true;
        }
        self.component
            .is(&graph.root_name, graph.root_version.as_deref())
            && (self.subcomponents.is_empty()
                || self
                    .subcomponents
                    .iter()
                    .any(|c| c.is(&found.package, Some(&found.version))))
    }
}

impl VexDocument {
    /// Loads an OpenVEX document.
    ///
    /// # Errors
    /// Returns [`VexError`] if the file cannot be read or breaks the specification.
    pub fn from_file(path: &Path) -> Result<Self, VexError> {
        let text = fs::read_to_string(path).map_err(|source| VexError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        let raw: RawDocument = serde_json::from_str(&text).map_err(|source| VexError::Json {
            path: path.to_path_buf(),
            source,
        })?;
        Self::check(raw).map_err(|problem| VexError::Invalid {
            path: path.to_path_buf(),
            problem,
        })
    }

    fn check(raw: RawDocument) -> Result<Self, String> {
        if !raw.context.starts_with("https://openvex.dev/ns") {
            return Err(format!("unknown @context `{}`", raw.context));
        }
        let mut statements = Vec::new();
        for s in raw.statements {
            let name = &s.vulnerability.name;
            if s.products.is_empty() {
                return Err(format!("the statement about {name} names no product"));
            }
            let filled = |text: Option<String>| text.filter(|t| !t.trim().is_empty());
            let justification = s.justification.map(|j| {
                let text = serde_json::to_value(j).ok();
                text.and_then(|t| t.as_str().map(str::to_string))
                    .unwrap_or_default()
            });
            let impact = filled(s.impact_statement);
            let reason = match s.status {
                VexStatus::NotAffected if justification.is_none() && impact.is_none() => {
                    return Err(format!(
                        "`not_affected` for {name} needs a justification or an impact_statement"
                    ));
                }
                VexStatus::NotAffected => {
                    let parts: Vec<String> = justification.into_iter().chain(impact).collect();
                    Some(parts.join(": "))
                }
                _ => filled(s.status_notes).or(impact),
            };
            statements.push(Statement {
                ids: std::iter::once(s.vulnerability.name)
                    .chain(s.vulnerability.aliases)
                    .collect(),
                products: s.products,
                status: s.status,
                reason,
                time: s.timestamp.unwrap_or(raw.timestamp),
            });
        }
        Ok(Self { statements })
    }

    /// The answer to an advisory. The latest statement counts, as the specification says.
    #[must_use]
    pub fn answer(&self, graph: &DependencyGraph, found: &AdvisoryMatch) -> Option<VexAnswer> {
        let about = |s: &&Statement| {
            s.ids
                .iter()
                .any(|id| id == &found.id || found.aliases.contains(id))
                && s.products.iter().any(|p| p.covers(graph, found))
        };
        let latest = self
            .statements
            .iter()
            .filter(about)
            .max_by_key(|s| s.time)?;
        let (accepted, fallback) = match latest.status {
            VexStatus::NotAffected => (true, ""),
            // The lockfile still has an affected version, so the bare word is not enough.
            VexStatus::Fixed => (
                latest.reason.is_some(),
                "Cargo.lock still has an affected version: explain the fix in status_notes",
            ),
            VexStatus::Affected => (false, "the product is affected"),
            VexStatus::UnderInvestigation => (false, "under investigation"),
        };
        Some(VexAnswer {
            status: latest.status,
            reason: latest.reason.clone().unwrap_or_else(|| fallback.into()),
            accepted,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::advisory::Rating;
    use serde_json::json;

    fn load(statements: &serde_json::Value) -> Result<VexDocument, String> {
        let raw = json!({
            "@context": "https://openvex.dev/ns/v0.2.0",
            "@id": "https://example.com/vex-1",
            "author": "Example",
            "timestamp": "2026-12-01T00:00:00Z",
            "version": 1,
            "statements": statements,
        });
        VexDocument::check(serde_json::from_value(raw).map_err(|e| e.to_string())?)
    }

    fn accepted(statements: &serde_json::Value) -> Option<bool> {
        let graph = DependencyGraph::from_lock_str(
            "version = 4\n[[package]]\nname = \"demo\"\nversion = \"1.0.0\"\n",
        )
        .unwrap();
        let found = AdvisoryMatch {
            id: "RUSTSEC-2026-1".into(),
            aliases: vec!["CVE-1".into()],
            package: "crc".into(),
            version: "3.4.0+a".into(),
            rating: Rating::Unrated,
            summary: String::new(),
            dev_only: false,
        };
        let answer = load(statements).unwrap().answer(&graph, &found)?;
        Some(answer.accepted)
    }

    fn statement(product: &serde_json::Value) -> serde_json::Value {
        json!({
            "vulnerability": { "name": "CVE-1" },
            "products": [product],
            "status": "not_affected",
            "justification": "vulnerable_code_not_in_execute_path",
        })
    }

    #[test]
    fn a_statement_counts_only_for_the_product_it_names() {
        let part = |id: &str| json!([{ "@id": id }]);
        for (product, want) in [
            (json!({ "@id": "pkg:cargo/crc@3.4.0%2Ba" }), Some(true)),
            (
                json!({ "identifiers": { "purl": "pkg:cargo/crc" } }),
                Some(true),
            ),
            (json!({ "@id": "pkg:cargo/demo@1.0.0" }), Some(true)),
            (
                json!({ "@id": "pkg:cargo/demo", "subcomponents": part("pkg:cargo/crc") }),
                Some(true),
            ),
            (
                json!({ "@id": "pkg:cargo/demo", "subcomponents": part("pkg:cargo/crc@3.3.0") }),
                None,
            ),
            (json!({ "@id": "pkg:cargo/demo@0.9.0" }), None),
            (
                json!({ "@id": "pkg:cargo/other", "subcomponents": part("pkg:cargo/crc") }),
                None,
            ),
            (json!({ "@id": "pkg:npm/crc" }), None),
        ] {
            assert_eq!(accepted(&json!([statement(&product)])), want, "{product}");
        }
    }

    #[test]
    fn the_latest_statement_counts() {
        let product = json!({ "@id": "pkg:cargo/crc" });
        let mut newer = statement(&product);
        newer["status"] = json!("affected");
        newer["timestamp"] = json!("2026-12-02T00:00:00Z");
        assert_eq!(accepted(&json!([newer, statement(&product)])), Some(false));
    }

    #[test]
    fn a_reason_is_required() {
        let product = json!({ "@id": "pkg:cargo/crc" });
        let with = |edit: &dyn Fn(&mut serde_json::Value)| {
            let mut s = statement(&product);
            s.as_object_mut().unwrap().remove("justification");
            edit(&mut s);
            json!([s])
        };
        assert!(load(&with(&|_| {}))
            .unwrap_err()
            .contains("needs a justification"));
        assert!(load(&with(&|s| s["impact_statement"] = json!(" "))).is_err());
        assert!(load(&with(&|s| s["justification"] = json!("trust me"))).is_err());
        assert!(load(&with(&|s| s["products"] = json!([]))).is_err());
        let impact = with(&|s| s["impact_statement"] = json!("the parser is never called"));
        assert_eq!(accepted(&impact), Some(true));

        let fixed = with(&|s| s["status"] = json!("fixed"));
        assert_eq!(accepted(&fixed), Some(false));
        let mut explained = fixed;
        explained[0]["status_notes"] = json!("patched in our fork");
        assert_eq!(accepted(&explained), Some(true));
    }
}
