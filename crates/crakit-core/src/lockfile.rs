//! Pure-Rust parser for `Cargo.lock` (v3 and v4) and workspace `Cargo.toml` manifests.
//!
//! Reads the lockfile directly instead of shelling out to `cargo metadata`, so SBOM
//! generation and CRA checks work offline without invoking the Rust compiler.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Errors raised while reading a Cargo project's manifest or lockfile.
#[derive(Debug, Error)]
pub enum LockfileError {
    /// Failed to read a file from disk.
    #[error("failed to read {path}: {source}")]
    Io {
        /// File path that failed.
        path: PathBuf,
        /// Underlying OS error.
        #[source]
        source: std::io::Error,
    },
    /// Invalid TOML syntax in `Cargo.lock` or `Cargo.toml`.
    #[error("failed to parse TOML in {path}: {source}")]
    Toml {
        /// File path that failed.
        path: PathBuf,
        /// Parser error message.
        #[source]
        source: toml::de::Error,
    },
    /// No `Cargo.lock` was found in the project root.
    #[error("missing Cargo.lock in {0}; run `cargo generate-lockfile` first")]
    MissingLockfile(PathBuf),
    /// Lockfile format version is not supported.
    #[error("unsupported Cargo.lock version {0}; supported versions are 3 and 4")]
    UnsupportedVersion(u32),
}

/// Source origin of a locked crate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum PackageSource {
    /// Published registry crate (e.g. `crates.io`).
    Registry(String),
    /// Git repository dependency.
    Git(String),
    /// Local workspace or path dependency with no external source URL.
    Local,
}

impl PackageSource {
    /// Returns the raw source URI if external.
    #[must_use]
    pub fn uri(&self) -> Option<&str> {
        match self {
            Self::Registry(s) | Self::Git(s) => Some(s.as_str()),
            Self::Local => None,
        }
    }

    /// True when the package originates from the local workspace / filesystem.
    #[must_use]
    pub const fn is_local(&self) -> bool {
        matches!(self, Self::Local)
    }
}

/// A resolved package entry from `Cargo.lock`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockedPackage {
    /// Crate name.
    pub name: String,
    /// Locked version string.
    pub version: String,
    /// Package origin.
    pub source: PackageSource,
    /// SHA-256 checksum recorded by Cargo (if registry-sourced).
    pub checksum: Option<String>,
    /// Declared license expression (populated for workspace members from `Cargo.toml`).
    pub license: Option<String>,
    /// Optional description (populated for workspace members from `Cargo.toml`).
    pub description: Option<String>,
    /// Optional repository URL (populated for workspace members from `Cargo.toml`).
    pub repository: Option<String>,
    /// Resolved dependency IDs matching [`LockedPackage::key`].
    pub dependencies: Vec<String>,
}

impl LockedPackage {
    /// Stable canonical identifier used internally for graph edges.
    #[must_use]
    pub fn key(&self) -> String {
        match &self.source {
            PackageSource::Registry(s) | PackageSource::Git(s) => {
                format!("{}@{} ({s})", self.name, self.version)
            }
            PackageSource::Local => format!("{}@{} (local)", self.name, self.version),
        }
    }

    /// RFC-style Package URL (`purl`) for Cargo packages.
    #[must_use]
    pub fn purl(&self) -> String {
        match &self.source {
            PackageSource::Registry(s) if s.contains("crates.io-index") => {
                format!("pkg:cargo/{}@{}", self.name, self.version)
            }
            PackageSource::Registry(s) => {
                format!(
                    "pkg:cargo/{}@{}?repository_url={}",
                    self.name,
                    self.version,
                    percent_encode_query(s)
                )
            }
            PackageSource::Git(s) => {
                format!(
                    "pkg:cargo/{}@{}?vcs_url={}",
                    self.name,
                    self.version,
                    percent_encode_query(s)
                )
            }
            PackageSource::Local => format!("pkg:cargo/{}@{}", self.name, self.version),
        }
    }
}

/// Complete deterministic dependency graph for a Cargo project or workspace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DependencyGraph {
    /// Lockfile format version (3 or 4).
    pub lock_version: u32,
    /// Root package name (workspace name or directory name if virtual workspace).
    pub root_name: String,
    /// Root package version (`0.0.0` if virtual workspace without a version).
    pub root_version: String,
    /// Root license expression when declared.
    pub root_license: Option<String>,
    /// Sorted list of local workspace member names.
    pub workspace_members: Vec<String>,
    /// Sorted list of all locked packages.
    pub packages: Vec<LockedPackage>,
}

impl DependencyGraph {
    /// Loads a [`DependencyGraph`] from a project directory containing `Cargo.lock`
    /// and (optionally) `Cargo.toml`.
    ///
    /// # Errors
    /// Returns [`LockfileError`] if the lockfile is missing, unsupported, or invalid TOML.
    pub fn from_project_dir(project_dir: &Path) -> Result<Self, LockfileError> {
        let lock_path = project_dir.join("Cargo.lock");
        if !lock_path.exists() {
            return Err(LockfileError::MissingLockfile(project_dir.to_path_buf()));
        }
        let manifest_path = project_dir.join("Cargo.toml");
        let manifest_meta = if manifest_path.exists() {
            Some(read_manifest_metadata(&manifest_path)?)
        } else {
            None
        };
        let lock_text = read_to_string(&lock_path)?;
        let mut graph = parse_cargo_lock(&lock_text, &lock_path)?;

        if let Some(meta) = manifest_meta {
            enrich_with_manifest(&mut graph, project_dir, &meta)?;
        }
        if graph.root_name.is_empty() {
            graph.root_name = project_dir
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("unknown")
                .to_string();
        }
        Ok(graph)
    }

    /// Parses a `Cargo.lock` string directly without reading `Cargo.toml`.
    ///
    /// # Errors
    /// Returns [`LockfileError`] if the lockfile TOML is invalid or its version is unsupported.
    pub fn from_lock_str(lock_text: &str) -> Result<Self, LockfileError> {
        parse_cargo_lock(lock_text, Path::new("Cargo.lock"))
    }

    /// Finds all locked packages whose name matches `name`.
    #[must_use]
    pub fn find_by_name<'a>(&'a self, name: &str) -> Vec<&'a LockedPackage> {
        self.packages.iter().filter(|p| p.name == name).collect()
    }

    /// Count of external (non-local) dependencies.
    #[must_use]
    pub fn external_count(&self) -> usize {
        self.packages
            .iter()
            .filter(|p| !p.source.is_local())
            .count()
    }

    /// Count of unique licenses recorded on packages.
    #[must_use]
    pub fn known_licenses(&self) -> BTreeSet<String> {
        self.packages
            .iter()
            .filter_map(|p| p.license.clone())
            .collect()
    }
}

#[derive(Debug, Deserialize)]
struct RawCargoLock {
    version: Option<u32>,
    #[serde(default)]
    package: Vec<RawLockPackage>,
}

#[derive(Debug, Deserialize)]
struct RawLockPackage {
    name: String,
    version: String,
    source: Option<String>,
    checksum: Option<String>,
    #[serde(default)]
    dependencies: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct RawManifest {
    package: Option<RawManifestPackage>,
    workspace: Option<RawWorkspace>,
}

#[derive(Debug, Deserialize)]
struct RawManifestPackage {
    name: Option<String>,
    version: Option<TomlFieldOrWorkspace>,
    license: Option<TomlFieldOrWorkspace>,
    description: Option<TomlFieldOrWorkspace>,
    repository: Option<TomlFieldOrWorkspace>,
}

#[derive(Debug, Deserialize)]
struct RawWorkspace {
    #[serde(default)]
    members: Vec<String>,
    package: Option<RawWorkspacePackage>,
}

#[derive(Debug, Deserialize)]
struct RawWorkspacePackage {
    version: Option<String>,
    license: Option<String>,
    description: Option<String>,
    repository: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum TomlFieldOrWorkspace {
    Value(String),
    Workspace { workspace: bool },
}

impl TomlFieldOrWorkspace {
    fn resolve<'a>(&'a self, ws_value: Option<&'a str>) -> Option<String> {
        match self {
            Self::Value(v) => Some(v.clone()),
            Self::Workspace { workspace: true } => ws_value.map(str::to_string),
            Self::Workspace { workspace: false } => None,
        }
    }
}

struct RootManifestMeta {
    package_name: Option<String>,
    package_version: Option<String>,
    package_license: Option<String>,
    ws_version: Option<String>,
    ws_license: Option<String>,
    ws_description: Option<String>,
    ws_repository: Option<String>,
    ws_members: Vec<String>,
}

fn read_to_string(path: &Path) -> Result<String, LockfileError> {
    fs::read_to_string(path).map_err(|source| LockfileError::Io {
        path: path.to_path_buf(),
        source,
    })
}

fn read_manifest_metadata(path: &Path) -> Result<RootManifestMeta, LockfileError> {
    let text = read_to_string(path)?;
    let raw: RawManifest = toml::from_str(&text).map_err(|source| LockfileError::Toml {
        path: path.to_path_buf(),
        source,
    })?;

    let ws_pkg = raw.workspace.as_ref().and_then(|w| w.package.as_ref());
    let ws_version = ws_pkg.and_then(|p| p.version.clone());
    let ws_license = ws_pkg.and_then(|p| p.license.clone());
    let ws_description = ws_pkg.and_then(|p| p.description.clone());
    let ws_repository = ws_pkg.and_then(|p| p.repository.clone());
    let ws_members = raw.workspace.map(|w| w.members).unwrap_or_default();

    let (package_name, package_version, package_license) = match raw.package {
        Some(pkg) => (
            pkg.name,
            pkg.version.and_then(|v| v.resolve(ws_version.as_deref())),
            pkg.license.and_then(|l| l.resolve(ws_license.as_deref())),
        ),
        None => (None, None, None),
    };

    Ok(RootManifestMeta {
        package_name,
        package_version,
        package_license,
        ws_version,
        ws_license,
        ws_description,
        ws_repository,
        ws_members,
    })
}

fn enrich_with_manifest(
    graph: &mut DependencyGraph,
    project_dir: &Path,
    meta: &RootManifestMeta,
) -> Result<(), LockfileError> {
    type MemberMeta = (Option<String>, Option<String>, Option<String>);
    let mut member_meta: BTreeMap<String, MemberMeta> = BTreeMap::new();

    if let Some(root_name) = &meta.package_name {
        graph.root_name.clone_from(root_name);
        if let Some(v) = &meta.package_version {
            graph.root_version.clone_from(v);
        }
        graph.root_license.clone_from(&meta.package_license);
        member_meta.insert(
            root_name.clone(),
            (
                meta.package_license.clone(),
                meta.ws_description.clone(),
                meta.ws_repository.clone(),
            ),
        );
    } else {
        graph.root_name = project_dir
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("workspace")
            .to_string();
        if let Some(v) = &meta.ws_version {
            graph.root_version.clone_from(v);
        }
        graph.root_license.clone_from(&meta.ws_license);
    }

    for pattern in &meta.ws_members {
        for member_dir in expand_member_pattern(project_dir, pattern) {
            let member_toml = member_dir.join("Cargo.toml");
            if !member_toml.exists() {
                continue;
            }
            let text = read_to_string(&member_toml)?;
            let raw: RawManifest = toml::from_str(&text).map_err(|source| LockfileError::Toml {
                path: member_toml.clone(),
                source,
            })?;
            if let Some(pkg) = raw.package {
                if let Some(name) = pkg.name {
                    let license = pkg
                        .license
                        .and_then(|l| l.resolve(meta.ws_license.as_deref()));
                    let desc = pkg
                        .description
                        .and_then(|d| d.resolve(meta.ws_description.as_deref()));
                    let repo = pkg
                        .repository
                        .and_then(|r| r.resolve(meta.ws_repository.as_deref()));
                    member_meta.insert(name, (license, desc, repo));
                }
            }
        }
    }

    for pkg in &mut graph.packages {
        if let Some((license, desc, repo)) = member_meta.get(&pkg.name) {
            if pkg.source.is_local() {
                pkg.license.clone_from(license);
                pkg.description.clone_from(desc);
                pkg.repository.clone_from(repo);
            }
        }
    }

    if graph.root_version == "0.0.0" {
        if let Some(first_local) = graph.packages.iter().find(|p| p.source.is_local()) {
            graph.root_version.clone_from(&first_local.version);
        }
    }
    Ok(())
}

/// Expands simple Cargo workspace member globs (`crates/*` or literal relative paths).
fn expand_member_pattern(root: &Path, pattern: &str) -> Vec<PathBuf> {
    if let Some(prefix) = pattern.strip_suffix("/*") {
        let base = root.join(prefix);
        let Ok(entries) = fs::read_dir(&base) else {
            return Vec::new();
        };
        let mut dirs: Vec<PathBuf> = entries
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.is_dir())
            .collect();
        dirs.sort();
        dirs
    } else {
        vec![root.join(pattern)]
    }
}

fn parse_cargo_lock(lock_text: &str, path: &Path) -> Result<DependencyGraph, LockfileError> {
    let normalized = lock_text.replace("\r\n", "\n");
    let raw: RawCargoLock = toml::from_str(&normalized).map_err(|source| LockfileError::Toml {
        path: path.to_path_buf(),
        source,
    })?;

    let lock_version = raw.version.unwrap_or(3);
    if !matches!(lock_version, 3 | 4) {
        return Err(LockfileError::UnsupportedVersion(lock_version));
    }

    // Build lookup index so bare dependency names ("serde") resolve cleanly to unique keys.
    let mut by_name: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
    let mut raw_packages = raw.package;
    raw_packages.sort_by(|a, b| {
        a.name
            .cmp(&b.name)
            .then_with(|| a.version.cmp(&b.version))
            .then_with(|| a.source.cmp(&b.source))
    });

    let mut pkg_keys = Vec::with_capacity(raw_packages.len());
    for pkg in &raw_packages {
        let source = parse_source(pkg.source.as_deref());
        let key = format_key(&pkg.name, &pkg.version, &source);
        by_name
            .entry(pkg.name.clone())
            .or_default()
            .push((pkg.version.clone(), key.clone()));
        pkg_keys.push((source, key));
    }

    let mut packages = Vec::with_capacity(raw_packages.len());
    let mut workspace_members = Vec::new();

    for (raw_pkg, (source, _key)) in raw_packages.into_iter().zip(pkg_keys) {
        if source.is_local() {
            workspace_members.push(raw_pkg.name.clone());
        }
        let mut resolved_deps = BTreeSet::new();
        for dep_spec in raw_pkg.dependencies {
            if let Some(resolved) = resolve_dep_spec(&dep_spec, &by_name) {
                resolved_deps.insert(resolved);
            }
        }
        packages.push(LockedPackage {
            name: raw_pkg.name,
            version: raw_pkg.version,
            source,
            checksum: raw_pkg.checksum,
            license: None,
            description: None,
            repository: None,
            dependencies: resolved_deps.into_iter().collect(),
        });
    }

    workspace_members.sort();
    workspace_members.dedup();

    let (root_name, root_version) = if workspace_members.len() == 1 {
        let member = &workspace_members[0];
        let pkg = packages
            .iter()
            .find(|p| p.source.is_local() && &p.name == member);
        match pkg {
            Some(p) => (p.name.clone(), p.version.clone()),
            None => (String::new(), "0.0.0".to_string()),
        }
    } else {
        (String::new(), "0.0.0".to_string())
    };

    Ok(DependencyGraph {
        lock_version,
        root_name,
        root_version,
        root_license: None,
        workspace_members,
        packages,
    })
}

fn parse_source(raw: Option<&str>) -> PackageSource {
    match raw {
        Some(s) if s.starts_with("git+") => PackageSource::Git(s.to_string()),
        Some(s) => PackageSource::Registry(s.to_string()),
        None => PackageSource::Local,
    }
}

fn format_key(name: &str, version: &str, source: &PackageSource) -> String {
    match source {
        PackageSource::Registry(s) | PackageSource::Git(s) => format!("{name}@{version} ({s})"),
        PackageSource::Local => format!("{name}@{version} (local)"),
    }
}

/// Resolves a `Cargo.lock` dependency entry like `"serde"`, `"syn 2.0.117"`,
/// or `"foo 0.1.0 (git+https://...)"` to a locked package key.
fn resolve_dep_spec(
    spec: &str,
    by_name: &BTreeMap<String, Vec<(String, String)>>,
) -> Option<String> {
    let mut parts = spec.split_whitespace();
    let name = parts.next()?;
    let version = parts.next();
    let source_part = parts.next();

    let candidates = by_name.get(name)?;
    if let Some(src) = source_part {
        let src_clean = src.trim_start_matches('(').trim_end_matches(')');
        if let Some((_, key)) = candidates
            .iter()
            .find(|(v, k)| version.is_none_or(|ver| v == ver) && k.contains(src_clean))
        {
            return Some(key.clone());
        }
    }
    if let Some(ver) = version {
        if let Some((_, key)) = candidates.iter().find(|(v, _)| v == ver) {
            return Some(key.clone());
        }
    }
    candidates.first().map(|(_, key)| key.clone())
}

fn percent_encode_query(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(char::from(byte));
            }
            _ => {
                use std::fmt::Write;
                let _ = write!(out, "%{byte:02X}");
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_LOCK_V4: &str = r#"
version = 4

[[package]]
name = "demo-app"
version = "0.2.0"
dependencies = [
 "serde",
 "sha2 0.10.9",
]

[[package]]
name = "serde"
version = "1.0.228"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "abc123"

[[package]]
name = "sha2"
version = "0.10.9"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "def456"
"#;

    #[test]
    fn parses_lock_v4_and_resolves_graph() {
        let graph = DependencyGraph::from_lock_str(SAMPLE_LOCK_V4).unwrap();
        assert_eq!(graph.lock_version, 4);
        assert_eq!(graph.root_name, "demo-app");
        assert_eq!(graph.root_version, "0.2.0");
        assert_eq!(graph.workspace_members, vec!["demo-app"]);
        assert_eq!(graph.external_count(), 2);

        let app = graph.find_by_name("demo-app")[0];
        assert_eq!(app.dependencies.len(), 2);
        assert!(app
            .dependencies
            .iter()
            .any(|d| d.starts_with("serde@1.0.228")));
        assert!(app
            .dependencies
            .iter()
            .any(|d| d.starts_with("sha2@0.10.9")));

        let serde = graph.find_by_name("serde")[0];
        assert_eq!(serde.purl(), "pkg:cargo/serde@1.0.228");
        assert_eq!(serde.checksum.as_deref(), Some("abc123"));
    }

    #[test]
    fn rejects_unsupported_lock_version() {
        let bad = "version = 99\n";
        let err = DependencyGraph::from_lock_str(bad).unwrap_err();
        assert!(matches!(err, LockfileError::UnsupportedVersion(99)));
    }

    #[test]
    fn normalizes_crlf_line_endings() {
        let crlf = SAMPLE_LOCK_V4.replace('\n', "\r\n");
        let graph = DependencyGraph::from_lock_str(&crlf).unwrap();
        assert_eq!(graph.packages.len(), 3);
    }

    #[test]
    fn parses_git_source_purl() {
        let lock = r#"
version = 4

[[package]]
name = "tgw-ota-core"
version = "0.1.0"
source = "git+https://github.com/Ellops/tgw-control-ota.git?rev=6e3507f#6e3507f123"
"#;
        let graph = DependencyGraph::from_lock_str(lock).unwrap();
        let pkg = &graph.packages[0];
        assert!(matches!(pkg.source, PackageSource::Git(_)));
        assert!(pkg
            .purl()
            .starts_with("pkg:cargo/tgw-ota-core@0.1.0?vcs_url="));
    }
}
