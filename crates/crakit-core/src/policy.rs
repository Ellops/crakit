//! Settings in `crakit.toml`, and the checks of `crakit check`.
//!
//! Each check names the part of the Cyber Resilience Act, Regulation (EU) 2024/2847, that
//! it helps with. The checks cover only what can be read from the project. Passing them
//! does not make a product conform to the regulation.

use std::fs;
use std::path::{Path, PathBuf};

use jiff::civil::Date;
use jiff::ToSpan;
use serde::{Deserialize, Deserializer, Serialize};
use thiserror::Error;

use crate::advisory::{AdvisoryDb, AdvisoryMatch, Severity};
use crate::bundle::ReleaseVerifyingKey;
use crate::lockfile::DependencyGraph;
use crate::vex::{VexAnswer, VexDocument};

/// Shortest support period in Art. 13(8), unless the product is used for less time.
const SUPPORT_YEARS: i64 = 5;
/// Age at which a copy of the advisories is reported as old.
const STALE_DAYS: i64 = 30;
/// Where GitHub looks for a security policy.
const SECURITY_FILES: [&str; 3] = ["SECURITY.md", ".github/SECURITY.md", "docs/SECURITY.md"];

/// Errors raised while reading a `crakit.toml` policy file.
#[derive(Debug, Error)]
pub enum PolicyError {
    /// Failed to read the policy file.
    #[error("failed to read {path}: {source}")]
    Io {
        /// File path.
        path: PathBuf,
        /// Underlying OS error.
        #[source]
        source: std::io::Error,
    },
    /// Invalid TOML, an unknown setting, or a value of the wrong kind.
    #[error("failed to parse policy {path}: {source}")]
    Toml {
        /// File path.
        path: PathBuf,
        /// TOML error.
        #[source]
        source: toml::de::Error,
    },
}

/// Settings from `crakit.toml`. An unknown name is an error, so a typing mistake cannot
/// switch a check off.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    /// Product name.
    pub product: String,
    /// Product version. Needed only for a workspace whose members have different versions.
    #[serde(default, deserialize_with = "filled")]
    pub version: Option<String>,
    /// Manufacturer or supplier name placed in SBOMs and manifests.
    #[serde(default, deserialize_with = "filled")]
    pub supplier: Option<String>,
    /// Where to report a vulnerability: an email address or a web page.
    #[serde(default, deserialize_with = "filled")]
    pub security_contact: Option<String>,
    /// First day the product was on the market (`YYYY-MM-DD`). The support period starts
    /// here.
    #[serde(default)]
    pub placed_on_market: Option<Date>,
    /// Last day of security updates (`YYYY-MM-DD`).
    #[serde(default)]
    pub support_until: Option<Date>,
    /// Why support lasts less than five years, if it does.
    #[serde(default, deserialize_with = "filled")]
    pub short_support_reason: Option<String>,
    /// Fail without a `SECURITY.md`.
    #[serde(default = "default_true")]
    pub require_security_md: bool,
    /// Warn when no release key is pinned.
    #[serde(default = "default_true")]
    pub require_signed_releases: bool,
    /// Ed25519 public key (64 hex characters) that signs the releases.
    #[serde(default, deserialize_with = "filled")]
    pub release_pubkey_hex: Option<String>,
    /// Lowest severity that fails the check. Lower ones are warnings.
    #[serde(default = "default_fail_severity")]
    pub fail_on_severity: Severity,
}

/// Reads a text setting. An empty one, as in the starter file, counts as not set.
fn filled<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<String>, D::Error> {
    let text = String::deserialize(deserializer)?;
    let text = text.trim();
    Ok((!text.is_empty()).then(|| text.to_string()))
}

const fn default_true() -> bool {
    true
}

const fn default_fail_severity() -> Severity {
    Severity::High
}

impl Policy {
    /// The settings of a project without a `crakit.toml`.
    #[must_use]
    pub const fn new(product: String) -> Self {
        Self {
            product,
            version: None,
            supplier: None,
            security_contact: None,
            placed_on_market: None,
            support_until: None,
            short_support_reason: None,
            require_security_md: true,
            require_signed_releases: true,
            release_pubkey_hex: None,
            fail_on_severity: default_fail_severity(),
        }
    }

    /// Loads a policy from a TOML file.
    ///
    /// # Errors
    /// Returns [`PolicyError`] if the file cannot be read, or has an unknown setting or a
    /// wrong value.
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

    /// A commented `crakit.toml` to start from. What only the manufacturer knows is left
    /// empty, so the check keeps asking for it.
    #[must_use]
    pub fn starter_toml(product: &str) -> String {
        let product = toml::Value::String(product.to_string());
        format!(
            r#"# Settings for `crakit check` and `crakit bundle`.
product = {product}
supplier = ""
# Where to report a vulnerability: an email address or a web page.
security_contact = ""

# First day on the market, and last day of security updates. The Cyber Resilience Act asks
# for at least five years, unless the product is expected to be used for less.
# placed_on_market = "YYYY-MM-DD"
# support_until = "YYYY-MM-DD"
# short_support_reason = ""

# Public key from `crakit keygen`. `crakit bundle` then refuses any other key.
# release_pubkey_hex = ""

# Lowest severity that fails the check: LOW, MEDIUM, HIGH or CRITICAL.
fail_on_severity = "HIGH"
"#
        )
    }
}

/// Result of a single check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum CheckStatus {
    /// Nothing to do.
    Pass,
    /// Something is missing or worth a look. Does not fail the command.
    Warn,
    /// Must be fixed. The command exits with code 2.
    Fail,
}

/// Result of one check, with the reason.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ControlResult {
    /// Stable name, such as `support-period`.
    pub id: &'static str,
    /// The part of the regulation it helps with.
    pub reference: &'static str,
    /// Short title.
    pub title: &'static str,
    /// Outcome.
    pub status: CheckStatus,
    /// What was found, and what to do about it.
    pub detail: String,
}

/// An advisory that applies, with what the VEX document says about it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AdvisoryFinding {
    /// The advisory.
    #[serde(flatten)]
    pub advisory: AdvisoryMatch,
    /// The latest VEX statement about it.
    pub vex: Option<VexAnswer>,
    /// True if it fails the check.
    pub blocking: bool,
}

impl AdvisoryFinding {
    /// True if an accepted VEX statement explains it.
    #[must_use]
    pub fn is_explained(&self) -> bool {
        self.vex.as_ref().is_some_and(|v| v.accepted)
    }

    fn label(&self) -> String {
        let AdvisoryMatch {
            id,
            package,
            version,
            rating,
            dev_only,
            ..
        } = &self.advisory;
        let tests = if *dev_only {
            ", used only by tests"
        } else {
            ""
        };
        format!("{id} ({package} {version}, {rating}{tests})")
    }
}

/// Results of all checks for a project.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EvaluationReport {
    /// Product name.
    pub product: String,
    /// Day of the check. Dates and advisories are compared with it.
    pub date: Date,
    /// Number of locked packages.
    pub package_count: usize,
    /// How many of them are not local.
    pub external_count: usize,
    /// The checks.
    pub controls: Vec<ControlResult>,
    /// Every advisory that applies, explained or not.
    pub advisories: Vec<AdvisoryFinding>,
    /// True when no check failed.
    pub passed: bool,
}

impl EvaluationReport {
    fn count(&self, status: CheckStatus) -> usize {
        self.controls.iter().filter(|c| c.status == status).count()
    }

    /// Number of failed checks.
    #[must_use]
    pub fn fail_count(&self) -> usize {
        self.count(CheckStatus::Fail)
    }

    /// Number of checks with a warning.
    #[must_use]
    pub fn warn_count(&self) -> usize {
        self.count(CheckStatus::Warn)
    }
}

type Outcome = (CheckStatus, String);

/// Runs all checks. `advisories` is `None` when the user gave no advisory database.
#[must_use]
pub fn evaluate_project(
    project_dir: &Path,
    graph: &DependencyGraph,
    policy: &Policy,
    advisories: Option<&AdvisoryDb>,
    vex: Option<&VexDocument>,
    today: Date,
) -> EvaluationReport {
    let findings = find_advisories(graph, policy, advisories, vex);
    let controls: Vec<ControlResult> = [
        (
            "sbom",
            "Annex I, Part II (1)",
            "SBOM can be made",
            check_sbom(graph),
        ),
        (
            "known-vulnerabilities",
            "Annex I, Part I (2)(a)",
            "No known vulnerabilities",
            check_advisories(advisories, &findings, today),
        ),
        (
            "disclosure",
            "Annex I, Part II (5) and (6)",
            "Vulnerability disclosure policy and contact",
            check_disclosure(project_dir, policy),
        ),
        (
            "support-period",
            "Art. 13(8)",
            "Support period",
            check_support(policy, today),
        ),
        (
            "release-key",
            "Annex I, Part II (7)",
            "Key for signed releases",
            check_release_key(policy),
        ),
    ]
    .into_iter()
    .map(|(id, reference, title, (status, detail))| ControlResult {
        id,
        reference,
        title,
        status,
        detail,
    })
    .collect();

    EvaluationReport {
        product: policy.product.clone(),
        date: today,
        package_count: graph.packages.len(),
        external_count: graph.external_count(),
        passed: controls.iter().all(|c| c.status != CheckStatus::Fail),
        controls,
        advisories: findings,
    }
}

fn check_sbom(graph: &DependencyGraph) -> Outcome {
    let shipped = graph.shipped().count();
    (
        CheckStatus::Pass,
        format!(
            "Cargo.lock lists {} packages: {shipped} for the product, {} used only by tests",
            graph.packages.len(),
            graph.packages.len() - shipped
        ),
    )
}

fn find_advisories(
    graph: &DependencyGraph,
    policy: &Policy,
    advisories: Option<&AdvisoryDb>,
    vex: Option<&VexDocument>,
) -> Vec<AdvisoryFinding> {
    let matches = advisories.map(|db| db.matches(graph)).unwrap_or_default();
    matches
        .into_iter()
        .map(|advisory| {
            let vex = vex.and_then(|doc| doc.answer(graph, &advisory));
            let explained = vex.as_ref().is_some_and(|v| v.accepted);
            AdvisoryFinding {
                blocking: !explained && advisory.rating.blocks(policy.fail_on_severity),
                advisory,
                vex,
            }
        })
        .collect()
}

fn check_advisories(
    advisories: Option<&AdvisoryDb>,
    findings: &[AdvisoryFinding],
    today: Date,
) -> Outcome {
    let Some(db) = advisories else {
        return (
            CheckStatus::Warn,
            "not checked: pass OSV records with --advisories".to_string(),
        );
    };
    let list = |found: &[&AdvisoryFinding]| {
        let labels: Vec<String> = found.iter().map(|f| f.label()).collect();
        labels.join("; ")
    };
    let (blocking, rest): (Vec<_>, Vec<_>) = findings.iter().partition(|f| f.blocking);
    let (explained, open): (Vec<_>, Vec<_>) = rest.into_iter().partition(|f| f.is_explained());

    let mut status = CheckStatus::Pass;
    let mut parts = Vec::new();
    if !blocking.is_empty() {
        status = CheckStatus::Fail;
        parts.push(format!("must be fixed or explained: {}", list(&blocking)));
    }
    if !open.is_empty() {
        status = status.max(CheckStatus::Warn);
        parts.push(format!("below the limit: {}", list(&open)));
    }
    if !explained.is_empty() {
        parts.push(format!("explained by VEX: {}", list(&explained)));
    }
    if findings.is_empty() {
        parts.push("no advisory applies".to_string());
    }
    let newest = match db.newest {
        Some(date) if date.saturating_add(STALE_DAYS.days()) < today => {
            status = status.max(CheckStatus::Warn);
            format!("newest from {date}, get a newer copy")
        }
        Some(date) => format!("newest from {date}"),
        None => {
            status = status.max(CheckStatus::Warn);
            "with no readable date".to_string()
        }
    };
    parts.push(format!("advisories read: {}, {newest}", db.records));
    (status, parts.join(". "))
}

fn check_disclosure(project_dir: &Path, policy: &Policy) -> Outcome {
    let file = SECURITY_FILES.iter().find(|name| {
        fs::read_to_string(project_dir.join(name)).is_ok_and(|text| !text.trim().is_empty())
    });
    match (file, &policy.security_contact) {
        (Some(file), Some(contact)) => (CheckStatus::Pass, format!("{file}, contact {contact}")),
        (Some(file), None) => (
            CheckStatus::Warn,
            format!("{file} found, but `security_contact` is not set in crakit.toml"),
        ),
        (None, _) => (
            if policy.require_security_md {
                CheckStatus::Fail
            } else {
                CheckStatus::Warn
            },
            "SECURITY.md is missing or empty: say how to report a vulnerability".to_string(),
        ),
    }
}

fn check_support(policy: &Policy, today: Date) -> Outcome {
    let Some(end) = policy.support_until else {
        return (
            CheckStatus::Warn,
            "`support_until` is not set in crakit.toml".to_string(),
        );
    };
    if end < today {
        return (CheckStatus::Fail, format!("support ended on {end}"));
    }
    let start = policy.placed_on_market.unwrap_or(today);
    let long_enough = start
        .checked_add(SUPPORT_YEARS.years())
        .is_ok_and(|five_years| end >= five_years);
    if long_enough {
        return (CheckStatus::Pass, format!("security updates until {end}"));
    }
    if let Some(reason) = &policy.short_support_reason {
        return (
            CheckStatus::Pass,
            format!("security updates until {end}, less than five years: {reason}"),
        );
    }
    if policy.placed_on_market.is_some() {
        (
            CheckStatus::Fail,
            format!(
                "{end} is less than five years after {start}: extend it, or set \
                 `short_support_reason` if the product is used for less time"
            ),
        )
    } else {
        (
            CheckStatus::Warn,
            format!(
                "{end} is less than five years from today: set `placed_on_market` if the \
                 product is already on the market"
            ),
        )
    }
}

fn check_release_key(policy: &Policy) -> Outcome {
    match &policy.release_pubkey_hex {
        Some(key) => match ReleaseVerifyingKey::from_hex(key) {
            Ok(key) => (
                CheckStatus::Pass,
                format!("only the key {}... can sign", &key.to_hex()[..12]),
            ),
            Err(err) => (CheckStatus::Fail, format!("`release_pubkey_hex`: {err}")),
        },
        None if policy.require_signed_releases => (
            CheckStatus::Warn,
            "`release_pubkey_hex` is not set, so any key can sign a release".to_string(),
        ),
        None => (CheckStatus::Pass, "not required by crakit.toml".to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TODAY: &str = "2026-12-20";

    fn day(text: &str) -> Date {
        text.parse().unwrap()
    }

    fn graph() -> DependencyGraph {
        DependencyGraph::from_lock_str(
            "version = 4\n[[package]]\nname = \"demo\"\nversion = \"0.1.0\"\n\
             [[package]]\nname = \"crc\"\nversion = \"3.4.0\"\n\
             source = \"registry+https://github.com/rust-lang/crates.io-index\"\n",
        )
        .unwrap()
    }

    fn policy(toml: &str) -> Policy {
        toml::from_str(&format!("product = \"demo\"\n{toml}")).unwrap()
    }

    fn advisory(severity: &str, modified: &str) -> AdvisoryDb {
        let mut db = AdvisoryDb::default();
        db.add_json(&format!(
            r#"{{"id":"RUSTSEC-1","modified":"{modified}T00:00:00Z",
                "database_specific":{{"severity":"{severity}"}},
                "affected":[{{"package":{{"ecosystem":"crates.io","name":"crc"}},
                "ranges":[{{"type":"SEMVER","events":[{{"introduced":"0"}}]}}]}}]}}"#
        ))
        .unwrap();
        db
    }

    #[test]
    fn unknown_settings_are_refused() {
        for wrong in [
            "fail_on_severty = \"LOW\"",
            "fail_on_severity = \"WORST\"",
            "support_until = \"next year\"",
        ] {
            let text = format!("product = \"demo\"\n{wrong}\n");
            assert!(toml::from_str::<Policy>(&text).is_err(), "{wrong}");
        }
    }

    #[test]
    fn the_starter_file_asks_for_what_it_cannot_know() {
        let starter: Policy = toml::from_str(&Policy::starter_toml("a \"b\" \\ c")).unwrap();
        assert_eq!(starter.product, "a \"b\" \\ c");
        assert_eq!(
            (&starter.supplier, &starter.security_contact),
            (&None, &None)
        );
        let tmp = tempfile::tempdir().unwrap();
        fs::write(tmp.path().join("SECURITY.md"), "Write to us.\n").unwrap();
        let report = evaluate_project(tmp.path(), &graph(), &starter, None, None, day(TODAY));
        assert!(report.passed);
        assert_eq!(report.warn_count(), 4);
    }

    #[test]
    fn support_lasts_five_years_or_has_a_reason() {
        for (toml, want) in [
            ("", CheckStatus::Warn),
            ("support_until = \"2026-12-19\"", CheckStatus::Fail),
            ("support_until = \"2027-02-01\"", CheckStatus::Warn),
            ("support_until = \"2031-12-20\"", CheckStatus::Pass),
            (
                "support_until = \"2028-01-01\"\nplaced_on_market = \"2023-01-01\"",
                CheckStatus::Pass,
            ),
            (
                "support_until = \"2027-12-31\"\nplaced_on_market = \"2023-01-01\"",
                CheckStatus::Fail,
            ),
            (
                "support_until = \"2028-01-01\"\nshort_support_reason = \"used for one season\"",
                CheckStatus::Pass,
            ),
            (
                "support_until = \"2028-01-01\"\nshort_support_reason = \" \"",
                CheckStatus::Warn,
            ),
        ] {
            assert_eq!(check_support(&policy(toml), day(TODAY)).0, want, "{toml}");
        }
    }

    #[test]
    fn a_security_file_needs_text() {
        let tmp = tempfile::tempdir().unwrap();
        let policy = policy("security_contact = \"security@example.com\"");
        let status = || check_disclosure(tmp.path(), &policy).0;
        assert_eq!(status(), CheckStatus::Fail);
        fs::write(tmp.path().join("SECURITY.md"), "\n").unwrap();
        assert_eq!(status(), CheckStatus::Fail);
        fs::create_dir(tmp.path().join(".github")).unwrap();
        fs::write(tmp.path().join(".github/SECURITY.md"), "Write to us.").unwrap();
        assert_eq!(status(), CheckStatus::Pass);
    }

    #[test]
    fn the_pinned_key_must_be_a_real_one() {
        let status =
            |key: &str| check_release_key(&policy(&format!("release_pubkey_hex = \"{key}\""))).0;
        let key = crate::bundle::ReleaseSigningKey::generate().verifying_key();
        assert_eq!(status(&key.to_hex()), CheckStatus::Pass);
        assert_eq!(status("abcd"), CheckStatus::Fail);
        assert_eq!(status(""), CheckStatus::Warn);
    }

    #[test]
    fn advisories_below_the_limit_are_still_shown() {
        let check = |db: &AdvisoryDb| {
            let findings = find_advisories(&graph(), &policy(""), Some(db), None);
            check_advisories(Some(db), &findings, day(TODAY))
        };
        let (status, detail) = check(&advisory("HIGH", TODAY));
        assert_eq!(status, CheckStatus::Fail, "{detail}");
        let (status, detail) = check(&advisory("MODERATE", TODAY));
        assert_eq!(status, CheckStatus::Warn);
        assert!(detail.contains("RUSTSEC-1 (crc 3.4.0, MEDIUM)"), "{detail}");
    }

    #[test]
    fn an_old_copy_of_the_advisories_is_a_warning() {
        let check =
            |modified: &str| check_advisories(Some(&advisory("LOW", modified)), &[], day(TODAY)).0;
        assert_eq!(check("2026-11-20"), CheckStatus::Pass);
        assert_eq!(check("2026-11-19"), CheckStatus::Warn);
        assert_eq!(check_advisories(None, &[], day(TODAY)).0, CheckStatus::Warn);
    }
}
