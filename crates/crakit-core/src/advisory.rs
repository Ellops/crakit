//! Known vulnerabilities, read from [OSV](https://ossf.github.io/osv-schema/) records.
//!
//! RustSec and the GitHub Advisory Database publish their crates.io advisories in this
//! format, so a copy can be downloaded once and used offline.
//!
//! When a record leaves something open, the answer is the careful one: a range that cannot
//! be read counts as affected, and a vulnerability without a severity counts as severe.

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use jiff::civil::Date;
use jiff::tz::TimeZone;
use jiff::Timestamp;
use semver::Version;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::lockfile::DependencyGraph;

/// Errors raised while loading advisories.
#[derive(Debug, Error)]
pub enum AdvisoryError {
    /// Failed to read a file or folder.
    #[error("failed to read {path}: {source}")]
    Io {
        /// File path.
        path: PathBuf,
        /// Underlying OS error.
        #[source]
        source: std::io::Error,
    },
    /// A file is not an OSV record, a list of them, or an OSV API answer.
    #[error("{path} is not OSV JSON: {source}")]
    Json {
        /// File path.
        path: PathBuf,
        /// JSON error.
        #[source]
        source: serde_json::Error,
    },
    /// Nothing to check against. Accepting this would look like a clean result.
    #[error("no crates.io advisories in {0}")]
    Empty(PathBuf),
}

/// Severity of a vulnerability.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Severity {
    /// Low impact (CVSS below 4.0).
    Low,
    /// Moderate impact (CVSS 4.0 to 6.9).
    Medium,
    /// High impact (CVSS 7.0 to 8.9).
    High,
    /// Critical impact (CVSS 9.0 and up).
    Critical,
}

/// What an advisory says about how serious it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rating {
    /// Not a vulnerability as such: `unmaintained`, `unsound` or `notice`.
    Informational(String),
    /// A vulnerability with a severity.
    Rated(Severity),
    /// A vulnerability that nobody has rated.
    Unrated,
}

impl Rating {
    /// Whether it has to be dealt with when `threshold` is the lowest severity that fails.
    #[must_use]
    pub fn blocks(&self, threshold: Severity) -> bool {
        match self {
            Self::Informational(_) => false,
            Self::Rated(severity) => *severity >= threshold,
            Self::Unrated => true,
        }
    }

    /// The more serious one. A known severity says more than none at all.
    fn merge(self, other: Self) -> Self {
        let rank = |r: &Self| match r {
            Self::Informational(_) => 0,
            Self::Unrated => 1,
            Self::Rated(severity) => 2 + *severity as u8,
        };
        if rank(&other) > rank(&self) {
            other
        } else {
            self
        }
    }
}

impl std::fmt::Display for Rating {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Informational(kind) => f.write_str(kind),
            Self::Rated(severity) => write!(f, "{}", format!("{severity:?}").to_uppercase()),
            Self::Unrated => f.write_str("not rated"),
        }
    }
}

impl Serialize for Rating {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EventKind {
    Introduced,
    Fixed,
    LastAffected,
    Limit,
}

/// `None` stands for `0`, the version before all others.
type Event = (Option<Version>, EventKind);

#[derive(Debug, Clone, PartialEq, Eq)]
struct Advisory {
    /// Its identifier, followed by its aliases.
    ids: Vec<String>,
    summary: String,
    rating: Rating,
    versions: Vec<String>,
    /// Sorted events per range. `None` for a range that cannot be read.
    ranges: Vec<Option<Vec<Event>>>,
}

/// Compares versions by precedence, which ignores build metadata such as `+1.5.0`.
fn cmp(a: Option<&Version>, b: Option<&Version>) -> Ordering {
    match (a, b) {
        (Some(a), Some(b)) => a.cmp_precedence(b),
        (a, b) => a.is_some().cmp(&b.is_some()),
    }
}

impl Advisory {
    /// The evaluation from the OSV schema.
    fn affects(&self, version: &str) -> bool {
        if self.versions.iter().any(|v| v == version) {
            return true;
        }
        if self.ranges.is_empty() {
            return self.versions.is_empty();
        }
        let Ok(version) = Version::parse(version) else {
            return true;
        };
        self.ranges.iter().any(|range| {
            let Some(events) = range else {
                return true;
            };
            let mut limits = events.iter().filter(|e| e.1 == EventKind::Limit).peekable();
            if limits.peek().is_some()
                && !limits.any(|(at, _)| cmp(Some(&version), at.as_ref()).is_lt())
            {
                return false;
            }
            let mut affected = false;
            for (at, kind) in events {
                let order = cmp(Some(&version), at.as_ref());
                match kind {
                    EventKind::Introduced if order.is_ge() => affected = true,
                    EventKind::Fixed if order.is_ge() => affected = false,
                    EventKind::LastAffected if order.is_gt() => affected = false,
                    _ => {}
                }
            }
            affected
        })
    }
}

/// crates.io treats `serde_json`, `serde-json` and `Serde-JSON` as one name, and advisories
/// do not always use the spelling of the crate.
fn canonical(name: &str) -> String {
    name.to_ascii_lowercase().replace('-', "_")
}

/// Advisories for crates.io, by crate name.
#[derive(Debug, Clone, Default)]
pub struct AdvisoryDb {
    by_crate: BTreeMap<String, Vec<Advisory>>,
    /// Number of records that name a crates.io crate and were not withdrawn.
    pub records: usize,
    /// When the newest record was last changed.
    pub newest: Option<Date>,
}

/// An advisory that applies to a locked package.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AdvisoryMatch {
    /// Advisory identifier, from RustSec if it has one.
    pub id: String,
    /// Other identifiers of the same problem.
    pub aliases: Vec<String>,
    /// Affected crate.
    pub package: String,
    /// Locked version.
    pub version: String,
    /// How serious it is.
    pub rating: Rating,
    /// Short description.
    pub summary: String,
    /// True when only tests, examples or benchmarks use the crate.
    pub dev_only: bool,
}

impl AdvisoryDb {
    /// Loads a file or a folder of `.json` files, including its subfolders.
    ///
    /// # Errors
    /// Returns [`AdvisoryError`] if a file cannot be read or is not OSV JSON, or if there is
    /// no crates.io advisory at all.
    pub fn load(path: &Path) -> Result<Self, AdvisoryError> {
        let mut db = Self::default();
        let mut queue = vec![path.to_path_buf()];
        while let Some(next) = queue.pop() {
            let io = |source| AdvisoryError::Io {
                path: next.clone(),
                source,
            };
            if next.is_dir() {
                for entry in fs::read_dir(&next).map_err(io)? {
                    let entry = entry.map_err(io)?.path();
                    if entry.is_dir() || entry.extension().is_some_and(|e| e == "json") {
                        queue.push(entry);
                    }
                }
            } else {
                let text = fs::read_to_string(&next).map_err(io)?;
                db.add_json(&text).map_err(|source| AdvisoryError::Json {
                    path: next.clone(),
                    source,
                })?;
            }
        }
        if db.records == 0 {
            return Err(AdvisoryError::Empty(path.to_path_buf()));
        }
        Ok(db)
    }

    /// Adds one record, a list of records, or an answer of the OSV API (`{"vulns": [...]}`).
    ///
    /// # Errors
    /// Returns an error if the text is none of these.
    pub fn add_json(&mut self, text: &str) -> Result<(), serde_json::Error> {
        #[derive(Deserialize)]
        struct Answer {
            vulns: Vec<RawRecord>,
        }
        // Tells a list from an object first, to keep the error message of the right one.
        let records = if text.trim_start().starts_with('[') {
            serde_json::from_str(text)?
        } else {
            match serde_json::from_str::<RawRecord>(text) {
                Ok(record) => vec![record],
                Err(err) => serde_json::from_str::<Answer>(text).map_err(|_| err)?.vulns,
            }
        };
        for record in records {
            self.add(&record);
        }
        Ok(())
    }

    fn add(&mut self, record: &RawRecord) {
        if record.withdrawn.is_some() {
            return;
        }
        let mut relevant = false;
        for affected in &record.affected {
            let Some(package) = &affected.package else {
                continue;
            };
            if package.ecosystem != "crates.io" {
                continue;
            }
            relevant = true;
            let advisory = Advisory {
                ids: std::iter::once(&record.id)
                    .chain(record.aliases.iter().flatten())
                    .cloned()
                    .collect(),
                summary: record.summary.clone().unwrap_or_default(),
                rating: rate(record, affected),
                versions: affected.versions.clone().unwrap_or_default(),
                ranges: affected
                    .ranges
                    .iter()
                    .flatten()
                    .map(RawRange::read)
                    .collect(),
            };
            self.by_crate
                .entry(canonical(&package.name))
                .or_default()
                .push(advisory);
        }
        if relevant {
            self.records += 1;
            let changed = record.modified.parse::<Timestamp>().ok();
            let changed = changed.map(|t| TimeZone::UTC.to_datetime(t).date());
            self.newest = self.newest.max(changed);
        }
    }

    /// Finds the advisories that apply to the locked packages, test-only ones included.
    #[must_use]
    pub fn matches(&self, graph: &DependencyGraph) -> Vec<AdvisoryMatch> {
        let mut found = Vec::new();
        for pkg in &graph.packages {
            let mut groups: Vec<Advisory> = Vec::new();
            for advisory in self
                .by_crate
                .get(&canonical(&pkg.name))
                .into_iter()
                .flatten()
            {
                if !advisory.affects(&pkg.version) {
                    continue;
                }
                // RustSec and GitHub often describe the same problem.
                let mut merged = advisory.clone();
                groups.retain(|group| {
                    let same = group.ids.iter().any(|id| merged.ids.contains(id));
                    if same {
                        merged.ids.extend(group.ids.iter().cloned());
                        merged.rating = merged.rating.clone().merge(group.rating.clone());
                        if merged.summary.is_empty() {
                            merged.summary.clone_from(&group.summary);
                        }
                    }
                    !same
                });
                groups.push(merged);
            }
            for mut group in groups {
                // RUSTSEC first, then by name.
                group
                    .ids
                    .sort_by_key(|id| (!id.starts_with("RUSTSEC-"), id.clone()));
                group.ids.dedup();
                found.push(AdvisoryMatch {
                    id: group.ids.remove(0),
                    aliases: group.ids,
                    package: pkg.name.clone(),
                    version: pkg.version.clone(),
                    rating: group.rating,
                    summary: group.summary,
                    dev_only: pkg.dev_only,
                });
            }
        }
        found.sort_by(|a, b| (&a.package, &a.version, &a.id).cmp(&(&b.package, &b.version, &b.id)));
        found
    }
}

#[derive(Debug, Deserialize)]
struct RawRecord {
    id: String,
    modified: String,
    withdrawn: Option<String>,
    aliases: Option<Vec<String>>,
    summary: Option<String>,
    severity: Option<Vec<RawSeverity>>,
    #[serde(default)]
    affected: Vec<RawAffected>,
    database_specific: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct RawSeverity {
    score: String,
}

#[derive(Debug, Deserialize)]
struct RawAffected {
    package: Option<RawPackage>,
    severity: Option<Vec<RawSeverity>>,
    ranges: Option<Vec<RawRange>>,
    versions: Option<Vec<String>>,
    database_specific: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct RawPackage {
    ecosystem: String,
    name: String,
}

#[derive(Debug, Deserialize)]
struct RawRange {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    events: Vec<BTreeMap<String, String>>,
}

impl RawRange {
    fn read(&self) -> Option<Vec<Event>> {
        if self.kind == "GIT" || self.events.is_empty() {
            return None;
        }
        let mut events = Vec::new();
        for (name, value) in self.events.iter().flatten() {
            let kind = match name.as_str() {
                "introduced" => EventKind::Introduced,
                "fixed" => EventKind::Fixed,
                "last_affected" => EventKind::LastAffected,
                "limit" if value == "*" => continue,
                "limit" => EventKind::Limit,
                _ => return None,
            };
            let version = match value.as_str() {
                "0" => None,
                value => Some(read_version(value)?),
            };
            events.push((version, kind));
        }
        events.sort_by(|a, b| cmp(a.0.as_ref(), b.0.as_ref()));
        Some(events)
    }
}

/// Reads a version. Some GitHub advisories shorten it, such as `0.65`.
fn read_version(raw: &str) -> Option<Version> {
    Version::parse(raw)
        .or_else(|_| Version::parse(&format!("{raw}.0")))
        .or_else(|_| Version::parse(&format!("{raw}.0.0")))
        .ok()
}

fn rate(record: &RawRecord, affected: &RawAffected) -> Rating {
    let text = |value: &Option<serde_json::Value>, key: &str| {
        value.as_ref()?.get(key)?.as_str().map(str::to_string)
    };
    if record.id.starts_with("MAL-") {
        return Rating::Rated(Severity::Critical); // malware
    }
    // The highest one, when a record has both CVSS 3 and 4.
    let scores = affected.severity.iter().chain(&record.severity).flatten();
    let cvss = scores.filter_map(|s| match s.score.parse::<cvss::Cvss>().ok()?.severity() {
        cvss::Severity::None | cvss::Severity::Low => Some(Severity::Low),
        cvss::Severity::Medium => Some(Severity::Medium),
        cvss::Severity::High => Some(Severity::High),
        cvss::Severity::Critical => Some(Severity::Critical),
    });
    if let Some(severity) = cvss.max() {
        return Rating::Rated(severity);
    }
    match text(&record.database_specific, "severity").as_deref() {
        Some("LOW") => return Rating::Rated(Severity::Low),
        Some("MODERATE" | "MEDIUM") => return Rating::Rated(Severity::Medium),
        Some("HIGH") => return Rating::Rated(Severity::High),
        Some("CRITICAL") => return Rating::Rated(Severity::Critical),
        _ => {}
    }
    text(&affected.database_specific, "informational")
        .map_or(Rating::Unrated, Rating::Informational)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn db(records: &serde_json::Value) -> AdvisoryDb {
        let mut db = AdvisoryDb::default();
        db.add_json(&records.to_string()).unwrap();
        db
    }

    fn record(id: &str, affected: &serde_json::Value) -> serde_json::Value {
        let mut affected = affected.clone();
        affected["package"] = json!({ "ecosystem": "crates.io", "name": "crc" });
        json!({ "id": id, "modified": "2026-12-01T00:00:00Z", "affected": [affected] })
    }

    fn range(events: &serde_json::Value) -> serde_json::Value {
        json!({ "ranges": [{ "type": "SEMVER", "events": events }] })
    }

    fn graph(version: &str) -> DependencyGraph {
        DependencyGraph::from_lock_str(&format!(
            "version = 4\n[[package]]\nname = \"crc\"\nversion = \"{version}\"\n\
             source = \"registry+https://github.com/rust-lang/crates.io-index\"\n"
        ))
        .unwrap()
    }

    fn affected(affected: &serde_json::Value, version: &str) -> bool {
        !db(&record("RUSTSEC-1", affected))
            .matches(&graph(version))
            .is_empty()
    }

    #[test]
    fn follows_the_osv_evaluation() {
        // The events of RUSTSEC-2021-0003, in another order.
        let two = range(&json!([
            { "introduced": "1.0.0" }, { "fixed": "1.6.1" },
            { "introduced": "0.6.3" }, { "fixed": "0.6.14" },
        ]));
        for (version, want) in [
            ("0.6.2", false),
            ("0.6.3", true),
            ("0.6.14", false),
            ("1.0.0", true),
            ("1.6.1-rc.1", true),
            ("1.6.1", false),
            ("1.6.1+build", false),
        ] {
            assert_eq!(affected(&two, version), want, "{version}");
        }
        let last = range(&json!([{ "introduced": "0" }, { "last_affected": "0.65" }]));
        assert!(affected(&last, "0.1.0-alpha"));
        assert!(affected(&last, "0.65.0"));
        assert!(!affected(&last, "0.65.1"));
        let limit = range(&json!([{ "introduced": "0" }, { "limit": "2.0.0" }]));
        assert!(affected(&limit, "1.9.0"));
        assert!(!affected(&limit, "2.0.0"));
        let exact = json!({ "versions": ["1.2.3"] });
        assert!(affected(&exact, "1.2.3"));
        assert!(!affected(&exact, "1.2.4"));
    }

    #[test]
    fn what_cannot_be_read_counts_as_affected() {
        for unreadable in [
            range(&json!([{ "introduced": "0" }, { "fixed": "next year" }])),
            range(&json!([{ "introduced": "0" }, { "repaired": "1.0.0" }])),
            range(&json!([])),
            json!({ "ranges": [{ "type": "GIT", "events": [{ "introduced": "0" }] }] }),
            json!({}),
        ] {
            assert!(affected(&unreadable, "9.9.9"), "{unreadable}");
        }
    }

    #[test]
    fn rates_from_cvss_then_from_the_database() {
        let all = range(&json!([{ "introduced": "0" }]));
        let rating = |edit: &dyn Fn(&mut serde_json::Value)| {
            let mut record = record("RUSTSEC-1", &all);
            edit(&mut record);
            db(&record).matches(&graph("1.0.0"))[0].rating.clone()
        };
        let critical = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"; // 9.8
        let medium = "CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N"; // 4.8
        assert_eq!(
            rating(&|r| r["severity"] = json!([{ "type": "CVSS_V4", "score": medium }])),
            Rating::Rated(Severity::Medium)
        );
        assert_eq!(
            rating(
                &|r| r["severity"] = json!([{ "type": "CVSS_V4", "score": medium }, { "type": "CVSS_V3", "score": critical }])
            ),
            Rating::Rated(Severity::Critical)
        );
        assert_eq!(
            rating(&|r| r["database_specific"] = json!({ "severity": "MODERATE" })),
            Rating::Rated(Severity::Medium)
        );
        assert_eq!(
            rating(&|r| r["affected"][0]["database_specific"] =
                json!({ "informational": "unmaintained" })),
            Rating::Informational("unmaintained".into())
        );
        assert_eq!(
            rating(&|r| r["id"] = json!("MAL-2026-1")),
            Rating::Rated(Severity::Critical)
        );
        assert_eq!(rating(&|_| {}), Rating::Unrated);
        assert!(Rating::Unrated.blocks(Severity::Critical));
    }

    #[test]
    fn one_problem_with_two_records_is_one_match() {
        let all = range(&json!([{ "introduced": "0" }]));
        let mut rustsec = record("RUSTSEC-2026-1", &all);
        rustsec["aliases"] = json!(["CVE-1"]);
        let mut github = record("GHSA-aaaa", &all);
        github["aliases"] = json!(["CVE-1"]);
        github["database_specific"] = json!({ "severity": "HIGH" });
        let mut withdrawn = record("RUSTSEC-2026-2", &all);
        withdrawn["withdrawn"] = json!("2026-12-02T00:00:00Z");

        let found = db(&json!([github, rustsec, withdrawn])).matches(&graph("1.0.0"));
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].id, "RUSTSEC-2026-1");
        assert_eq!(found[0].aliases, ["CVE-1", "GHSA-aaaa"]);
        assert_eq!(found[0].rating, Rating::Rated(Severity::High));
    }

    #[test]
    fn the_spelling_of_the_name_does_not_matter() {
        let mut other = record("RUSTSEC-1", &range(&json!([{ "introduced": "0" }])));
        other["affected"][0]["package"]["name"] = json!("Embedded_HAL");
        let lock = "version = 4\n[[package]]\nname = \"embedded-hal\"\nversion = \"1.0.0\"\n";
        let graph = DependencyGraph::from_lock_str(lock).unwrap();
        assert_eq!(db(&other).matches(&graph).len(), 1);
    }

    #[test]
    fn a_folder_without_crate_advisories_is_an_error() {
        let tmp = tempfile::tempdir().unwrap();
        assert!(matches!(
            AdvisoryDb::load(tmp.path()),
            Err(AdvisoryError::Empty(_))
        ));
        let mut npm = record("GHSA-npm", &json!({}));
        npm["affected"][0]["package"]["ecosystem"] = json!("npm");
        fs::write(tmp.path().join("npm.json"), npm.to_string()).unwrap();
        assert!(matches!(
            AdvisoryDb::load(tmp.path()),
            Err(AdvisoryError::Empty(_))
        ));
        fs::write(tmp.path().join("broken.json"), "{\"id\":").unwrap();
        assert!(matches!(
            AdvisoryDb::load(tmp.path()),
            Err(AdvisoryError::Json { .. })
        ));
    }
}
