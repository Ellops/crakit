//! Parser for `Cargo.lock` (v3 and v4) and the `Cargo.toml` files of the local crates.
//!
//! Reads the files directly instead of running `cargo metadata`, so it works without a
//! Rust toolchain and without network access.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};

use serde::Deserialize;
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
    #[error("no Cargo.lock in {0}: pass the workspace root, or run `cargo generate-lockfile`")]
    MissingLockfile(PathBuf),
    /// Lockfile format version is not supported.
    #[error("unsupported Cargo.lock version {0}; supported versions are 3 and 4")]
    UnsupportedVersion(u32),
    /// Lockfile without a version line, which means format 1 or 2.
    #[error(
        "Cargo.lock has no `version` line (format 1 or 2, which can lack checksums); \
         update it with a current `cargo generate-lockfile`"
    )]
    LegacyVersion,
    /// A dependency entry points to a package that the lockfile does not contain.
    #[error(
        "Cargo.lock is damaged: `{package}` depends on `{dependency}`, which it does not list"
    )]
    UnknownDependency {
        /// Package with the entry.
        package: String,
        /// The entry that could not be resolved.
        dependency: String,
    },
    /// The root package is not in the lockfile.
    #[error("Cargo.lock does not list `{0}` from Cargo.toml: it is out of date")]
    RootNotLocked(String),
    /// A `workspace.members` pattern is not valid.
    #[error("invalid workspace member pattern `{0}`")]
    MemberPattern(String),
}

/// Source values that mean crates.io.
const CRATES_IO: [&str; 2] = [
    "registry+https://github.com/rust-lang/crates.io-index",
    "sparse+https://index.crates.io/",
];

/// Source origin of a locked crate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PackageSource {
    /// Crate published on crates.io.
    CratesIo,
    /// Crate from another registry, with its index address.
    Registry(String),
    /// Git repository dependency, as `git+<url>@<commit>`.
    Git(String),
    /// Workspace member or path dependency.
    Local,
}

impl PackageSource {
    fn parse(raw: Option<&str>) -> Self {
        match raw {
            None => Self::Local,
            Some(s) if CRATES_IO.contains(&s) => Self::CratesIo,
            Some(s) if s.starts_with("git+") => {
                let (address, commit) = s.split_once('#').unwrap_or((s, ""));
                let address = address.split('?').next().unwrap_or(address);
                if commit.is_empty() {
                    Self::Git(address.to_string())
                } else {
                    Self::Git(format!("{address}@{commit}"))
                }
            }
            Some(s) => Self::Registry(
                s.trim_start_matches("registry+")
                    .trim_start_matches("sparse+")
                    .to_string(),
            ),
        }
    }

    /// True for workspace members and path dependencies.
    #[must_use]
    pub const fn is_local(&self) -> bool {
        matches!(self, Self::Local)
    }
}

/// A resolved package entry from `Cargo.lock`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockedPackage {
    /// Crate name.
    pub name: String,
    /// Locked version string.
    pub version: String,
    /// Package origin.
    pub source: PackageSource,
    /// SHA-256 of the `.crate` file, recorded by Cargo for registry crates.
    pub checksum: Option<String>,
    /// Declared license expression (local crates only, from their `Cargo.toml`).
    pub license: Option<String>,
    /// Description (local crates only, from their `Cargo.toml`).
    pub description: Option<String>,
    /// Repository URL (local crates only, from their `Cargo.toml`).
    pub repository: Option<String>,
    /// Keys ([`LockedPackage::key`]) of the packages it needs to build or run.
    pub dependencies: Vec<String>,
    /// Keys of packages that only its tests, examples and benchmarks need.
    pub dev_dependencies: Vec<String>,
    /// True when it is reachable only through `[dev-dependencies]`, so it is not part of
    /// the product.
    pub dev_only: bool,
}

impl LockedPackage {
    /// Stable identifier used for graph edges.
    #[must_use]
    pub fn key(&self) -> String {
        let origin = match &self.source {
            PackageSource::CratesIo => "crates.io",
            PackageSource::Registry(s) | PackageSource::Git(s) => s,
            PackageSource::Local => "local",
        };
        format!("{}@{} ({origin})", self.name, self.version)
    }

    /// Package URL (`purl`).
    #[must_use]
    pub fn purl(&self) -> String {
        let base = format!(
            "pkg:cargo/{}@{}",
            self.name,
            percent_encode(&self.version, b":")
        );
        match &self.source {
            PackageSource::CratesIo | PackageSource::Local => base,
            PackageSource::Registry(s) => {
                format!("{base}?repository_url={}", percent_encode(s, b":/"))
            }
            PackageSource::Git(s) => format!("{base}?vcs_url={}", percent_encode(s, b":/")),
        }
    }

    /// Address the exact source can be downloaded from, if the lockfile tells.
    #[must_use]
    pub fn download_url(&self) -> Option<String> {
        match &self.source {
            PackageSource::CratesIo => Some(format!(
                "https://static.crates.io/crates/{0}/{0}-{1}.crate",
                self.name,
                percent_encode(&self.version, b"")
            )),
            PackageSource::Git(s) => Some(s.clone()),
            PackageSource::Registry(_) | PackageSource::Local => None,
        }
    }
}

/// Dependency graph of a Cargo package or workspace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DependencyGraph {
    /// Lockfile format version (3 or 4).
    pub lock_version: u32,
    /// Name of the product: the root package, or the workspace folder if there is none.
    pub root_name: String,
    /// Version of the product. `None` when the workspace members have different versions.
    pub root_version: Option<String>,
    /// Root license expression when declared.
    pub root_license: Option<String>,
    /// Key of the root package. `None` for a workspace with several members and no root.
    pub root_key: Option<String>,
    /// Sorted list of local crate names.
    pub workspace_members: Vec<String>,
    /// Sorted list of all locked packages.
    pub packages: Vec<LockedPackage>,
}

impl DependencyGraph {
    /// Loads the graph from a project directory with `Cargo.lock` and (optionally)
    /// `Cargo.toml`.
    ///
    /// # Errors
    /// Returns [`LockfileError`] if a file cannot be read or parsed, or if the lockfile is
    /// missing, unsupported, damaged or out of date.
    pub fn from_project_dir(project_dir: &Path) -> Result<Self, LockfileError> {
        let lock_path = project_dir.join("Cargo.lock");
        if !lock_path.exists() {
            return Err(LockfileError::MissingLockfile(project_dir.to_path_buf()));
        }
        let mut graph = parse_cargo_lock(&read_to_string(&lock_path)?, &lock_path)?;
        let manifest_path = project_dir.join("Cargo.toml");
        if manifest_path.exists() {
            let manifest = read_manifest(&manifest_path)?;
            let locals = read_local_crates(project_dir, &manifest)?;
            graph.apply_manifests(project_dir, &manifest, &locals)?;
        }
        Ok(graph)
    }

    /// Parses a `Cargo.lock` string without reading any `Cargo.toml`.
    ///
    /// # Errors
    /// Returns [`LockfileError`] if the lockfile is invalid or its version is unsupported.
    pub fn from_lock_str(lock_text: &str) -> Result<Self, LockfileError> {
        parse_cargo_lock(lock_text, Path::new("Cargo.lock"))
    }

    /// Names the product of a workspace that has no root package. The folder name is only a
    /// guess, and it can differ between two checkouts of the same code.
    pub fn name_workspace(&mut self, product: &str, version: Option<&str>) {
        if self.root_key.is_none() {
            self.root_name = product.to_string();
            if let Some(version) = version {
                self.root_version = Some(version.to_string());
            }
        }
    }

    /// Finds all locked packages whose name matches `name`.
    #[must_use]
    pub fn find_by_name<'a>(&'a self, name: &str) -> Vec<&'a LockedPackage> {
        self.packages.iter().filter(|p| p.name == name).collect()
    }

    /// Packages that are part of the product (all but the test-only ones).
    pub fn shipped(&self) -> impl Iterator<Item = &LockedPackage> {
        self.packages.iter().filter(|p| !p.dev_only)
    }

    /// Count of external (non-local) packages.
    #[must_use]
    pub fn external_count(&self) -> usize {
        self.packages
            .iter()
            .filter(|p| !p.source.is_local())
            .count()
    }

    fn apply_manifests(
        &mut self,
        project_dir: &Path,
        manifest: &RawManifest,
        locals: &BTreeMap<String, LocalCrate>,
    ) -> Result<(), LockfileError> {
        for pkg in self.packages.iter_mut().filter(|p| p.source.is_local()) {
            let Some(local) = locals.get(&pkg.name) else {
                continue; // no manifest found: its dependencies all count as shipped
            };
            pkg.license.clone_from(&local.license);
            pkg.description.clone_from(&local.description);
            pkg.repository.clone_from(&local.repository);
            let (dev, needed) =
                std::mem::take(&mut pkg.dependencies)
                    .into_iter()
                    .partition(|key| {
                        let name = key.split('@').next().unwrap_or(key);
                        local.dev.contains(name) && !local.needed.contains(name)
                    });
            pkg.dependencies = needed;
            pkg.dev_dependencies = dev;
        }
        self.mark_dev_only();

        if let Some(name) = manifest.package.as_ref().and_then(|p| p.name.as_ref()) {
            let root = self
                .packages
                .iter()
                .find(|p| p.source.is_local() && &p.name == name)
                .ok_or_else(|| LockfileError::RootNotLocked(name.clone()))?;
            self.root_name.clone_from(name);
            self.root_version = Some(root.version.clone());
            self.root_license.clone_from(&root.license);
            self.root_key = Some(root.key());
        } else if let Some(key) = &self.root_key {
            let root = self.packages.iter().find(|p| &p.key() == key);
            self.root_license = root.and_then(|p| p.license.clone());
        } else {
            // `.` has no name of its own, so ask for the full path.
            let full = fs::canonicalize(project_dir).unwrap_or_else(|_| project_dir.to_path_buf());
            if let Some(name) = full.file_name().and_then(|n| n.to_str()) {
                self.root_name = name.to_string();
            }
            let shared = manifest.workspace.as_ref().and_then(|w| w.package.as_ref());
            if let Some(version) = shared.and_then(|p| p.version.clone()) {
                self.root_version = Some(version);
            }
            self.root_license = shared.and_then(|p| p.license.as_deref().map(spdx_license));
        }
        Ok(())
    }

    /// Marks what cannot be reached from a local crate without a dev-dependency.
    fn mark_dev_only(&mut self) {
        let by_key: BTreeMap<String, &LockedPackage> =
            self.packages.iter().map(|p| (p.key(), p)).collect();
        let mut shipped = BTreeSet::new();
        let mut queue: Vec<String> = self
            .packages
            .iter()
            .filter(|p| p.source.is_local())
            .map(LockedPackage::key)
            .collect();
        while let Some(key) = queue.pop() {
            if let Some(pkg) = by_key.get(&key) {
                if shipped.insert(key) {
                    queue.extend(pkg.dependencies.iter().cloned());
                }
            }
        }
        for pkg in &mut self.packages {
            pkg.dev_only = !shipped.contains(&pkg.key());
        }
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

type DepTable = BTreeMap<String, toml::Value>;

#[derive(Debug, Deserialize)]
struct RawManifest {
    package: Option<RawManifestPackage>,
    workspace: Option<RawWorkspace>,
    #[serde(flatten)]
    deps: RawDeps,
    #[serde(default)]
    target: BTreeMap<String, RawDeps>,
}

#[derive(Debug, Default, Deserialize)]
struct RawDeps {
    #[serde(default)]
    dependencies: DepTable,
    #[serde(default, rename = "build-dependencies", alias = "build_dependencies")]
    build: DepTable,
    #[serde(default, rename = "dev-dependencies", alias = "dev_dependencies")]
    dev: DepTable,
}

#[derive(Debug, Deserialize)]
struct RawManifestPackage {
    name: Option<String>,
    license: Option<OwnOrInherited>,
    description: Option<OwnOrInherited>,
    repository: Option<OwnOrInherited>,
}

#[derive(Debug, Deserialize)]
struct RawWorkspace {
    #[serde(default)]
    members: Vec<String>,
    #[serde(default)]
    exclude: Vec<String>,
    #[serde(default)]
    dependencies: DepTable,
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
enum OwnOrInherited {
    Own(String),
    Inherited { workspace: bool },
}

impl OwnOrInherited {
    fn resolve(field: Option<&Self>, shared: Option<&String>) -> Option<String> {
        match field? {
            Self::Own(v) => Some(v.clone()),
            Self::Inherited { workspace } => shared.filter(|_| *workspace).cloned(),
        }
    }
}

/// What the `Cargo.toml` of a local crate adds to its lockfile entry.
#[derive(Debug, Default)]
struct LocalCrate {
    license: Option<String>,
    description: Option<String>,
    repository: Option<String>,
    /// Package names in `[dependencies]` and `[build-dependencies]`.
    needed: BTreeSet<String>,
    /// Package names in `[dev-dependencies]`.
    dev: BTreeSet<String>,
}

fn read_to_string(path: &Path) -> Result<String, LockfileError> {
    fs::read_to_string(path).map_err(|source| LockfileError::Io {
        path: path.to_path_buf(),
        source,
    })
}

fn read_manifest(path: &Path) -> Result<RawManifest, LockfileError> {
    toml::from_str(&read_to_string(path)?).map_err(|source| LockfileError::Toml {
        path: path.to_path_buf(),
        source,
    })
}

/// Reads the manifests of the root, the workspace members and every path dependency.
fn read_local_crates(
    root: &Path,
    root_manifest: &RawManifest,
) -> Result<BTreeMap<String, LocalCrate>, LockfileError> {
    let no_deps = DepTable::new();
    let workspace = root_manifest.workspace.as_ref();
    let shared_deps = workspace.map_or(&no_deps, |w| &w.dependencies);
    let shared = workspace.and_then(|w| w.package.as_ref());

    let mut crates = BTreeMap::new();
    let mut seen = BTreeSet::new();
    let mut queue = VecDeque::from([root.to_path_buf()]);
    if let Some(workspace) = workspace {
        queue.extend(member_dirs(root, workspace)?);
    }
    while let Some(dir) = queue.pop_front() {
        let path = dir.join("Cargo.toml");
        if !path.is_file() || !seen.insert(fs::canonicalize(&path).unwrap_or(path.clone())) {
            continue;
        }
        let manifest = read_manifest(&path)?;
        let mut local = LocalCrate::default();
        for deps in std::iter::once(&manifest.deps).chain(manifest.target.values()) {
            for (table, is_dev) in [
                (&deps.dependencies, false),
                (&deps.build, false),
                (&deps.dev, true),
            ] {
                for (alias, spec) in table {
                    let inherited = spec.get("workspace").and_then(toml::Value::as_bool);
                    let (spec, base) = match shared_deps.get(alias) {
                        Some(shared) if inherited == Some(true) => (shared, root),
                        _ => (spec, dir.as_path()),
                    };
                    let field = |name| spec.get(name).and_then(toml::Value::as_str);
                    if let Some(rel) = field("path") {
                        queue.push_back(base.join(rel));
                    }
                    let name = field("package").unwrap_or(alias).to_string();
                    if is_dev {
                        local.dev.insert(name);
                    } else {
                        local.needed.insert(name);
                    }
                }
            }
        }
        let Some(package) = manifest.package else {
            continue;
        };
        if let Some(name) = package.name {
            let own = |field: Option<&OwnOrInherited>, shared: Option<&String>| {
                OwnOrInherited::resolve(field, shared)
            };
            local.license = own(
                package.license.as_ref(),
                shared.and_then(|s| s.license.as_ref()),
            )
            .map(|l| spdx_license(&l));
            local.description = own(
                package.description.as_ref(),
                shared.and_then(|s| s.description.as_ref()),
            );
            local.repository = own(
                package.repository.as_ref(),
                shared.and_then(|s| s.repository.as_ref()),
            );
            crates.insert(name, local);
        }
    }
    Ok(crates)
}

/// Cargo's old `MIT/Apache-2.0` form means the same as `MIT OR Apache-2.0`.
fn spdx_license(raw: &str) -> String {
    raw.split('/')
        .map(str::trim)
        .collect::<Vec<_>>()
        .join(" OR ")
}

/// Expands `workspace.members`, which can contain globs, and drops `workspace.exclude`.
fn member_dirs(root: &Path, workspace: &RawWorkspace) -> Result<Vec<PathBuf>, LockfileError> {
    let excluded: Vec<PathBuf> = workspace.exclude.iter().map(|e| root.join(e)).collect();
    let mut dirs = Vec::new();
    for member in &workspace.members {
        let bad = || LockfileError::MemberPattern(member.clone());
        let escaped_root = glob::Pattern::escape(root.to_str().ok_or_else(bad)?);
        for dir in glob::glob(&format!("{escaped_root}/{member}")).map_err(|_| bad())? {
            let dir = dir.map_err(|_| bad())?;
            if !excluded.iter().any(|e| dir.starts_with(e)) {
                dirs.push(dir);
            }
        }
    }
    Ok(dirs)
}

fn parse_cargo_lock(lock_text: &str, path: &Path) -> Result<DependencyGraph, LockfileError> {
    let raw: RawCargoLock = toml::from_str(lock_text).map_err(|source| LockfileError::Toml {
        path: path.to_path_buf(),
        source,
    })?;
    let lock_version = raw.version.ok_or(LockfileError::LegacyVersion)?;
    if !matches!(lock_version, 3 | 4) {
        return Err(LockfileError::UnsupportedVersion(lock_version));
    }

    let mut wanted = Vec::with_capacity(raw.package.len());
    let mut packages: Vec<LockedPackage> = Vec::with_capacity(raw.package.len());
    for pkg in raw.package {
        let package = LockedPackage {
            source: PackageSource::parse(pkg.source.as_deref()),
            name: pkg.name,
            version: pkg.version,
            checksum: pkg.checksum,
            license: None,
            description: None,
            repository: None,
            dependencies: Vec::new(),
            dev_dependencies: Vec::new(),
            dev_only: false,
        };
        wanted.push((package.key(), pkg.dependencies));
        packages.push(package);
    }
    packages.sort_by_cached_key(|p| (p.name.clone(), p.version.clone(), p.key()));

    let mut by_name: BTreeMap<&str, Vec<&LockedPackage>> = BTreeMap::new();
    for pkg in &packages {
        by_name.entry(&pkg.name).or_default().push(pkg);
    }
    let mut edges: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (key, specs) in wanted {
        let mut resolved = BTreeSet::new();
        for spec in specs {
            let found = resolve_dep_spec(&spec, &by_name).ok_or_else(|| {
                LockfileError::UnknownDependency {
                    package: key.clone(),
                    dependency: spec.clone(),
                }
            })?;
            resolved.insert(found.key());
        }
        edges.insert(key, resolved.into_iter().collect());
    }
    for pkg in &mut packages {
        pkg.dependencies = edges.remove(&pkg.key()).unwrap_or_default();
    }

    let locals: Vec<&LockedPackage> = packages.iter().filter(|p| p.source.is_local()).collect();
    let mut workspace_members: Vec<String> = locals.iter().map(|p| p.name.clone()).collect();
    workspace_members.dedup();
    let single = match locals.as_slice() {
        [only] => Some(*only),
        _ => None,
    };
    let same_version = locals
        .first()
        .filter(|first| locals.iter().all(|p| p.version == first.version));

    Ok(DependencyGraph {
        lock_version,
        root_name: single.map_or_else(|| "workspace".to_string(), |p| p.name.clone()),
        root_version: same_version.map(|p| p.version.clone()),
        root_license: None,
        root_key: single.map(LockedPackage::key),
        workspace_members,
        packages,
    })
}

/// Resolves an entry like `serde`, `syn 2.0.117` or `foo 0.1.0 (git+https://...)`.
///
/// Cargo writes the version only when the name is ambiguous, and the source only when the
/// version is too. Anything that still fits several packages is an error, not a guess.
fn resolve_dep_spec<'a>(
    spec: &str,
    by_name: &BTreeMap<&str, Vec<&'a LockedPackage>>,
) -> Option<&'a LockedPackage> {
    let mut parts = spec.split_whitespace();
    let mut found = by_name.get(parts.next()?)?.clone();
    if let Some(version) = parts.next() {
        found.retain(|p| p.version == version);
    }
    if let Some(source) = parts.next() {
        let source = source.trim_start_matches('(').trim_end_matches(')');
        let wanted = PackageSource::parse(Some(source));
        found.retain(|p| match (&p.source, &wanted) {
            // The entry can leave out the commit.
            (PackageSource::Git(have), PackageSource::Git(want)) => {
                have == want || have.starts_with(&format!("{want}@"))
            }
            (have, want) => have == want,
        });
    } else if found.len() > 1 {
        found.retain(|p| p.source.is_local()); // local crates have no source to write
    }
    match found.as_slice() {
        [only] => Some(*only),
        _ => None,
    }
}

/// Percent-encodes everything but unreserved characters and the ones in `keep`.
pub(crate) fn percent_encode(input: &str, keep: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || b"-_.~".contains(&byte) || keep.contains(&byte) {
            out.push(char::from(byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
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
        assert_eq!(graph.root_version.as_deref(), Some("0.2.0"));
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
    fn git_and_other_registries_get_addresses_a_tool_can_use() {
        let lock = r#"
version = 4

[[package]]
name = "ota"
version = "0.1.0"
source = "git+https://github.com/Ellops/ota.git?rev=6e3507f#6e3507f123"

[[package]]
name = "private"
version = "1.0.0+build.5"
source = "sparse+https://crates.example.com/index/"
"#;
        let graph = DependencyGraph::from_lock_str(lock).unwrap();
        let ota = &graph.packages[0];
        assert_eq!(
            ota.purl(),
            "pkg:cargo/ota@0.1.0?vcs_url=git%2Bhttps://github.com/Ellops/ota.git%406e3507f123"
        );
        assert_eq!(
            ota.download_url().as_deref(),
            Some("git+https://github.com/Ellops/ota.git@6e3507f123")
        );
        let private = &graph.packages[1];
        assert_eq!(
            private.purl(),
            "pkg:cargo/private@1.0.0%2Bbuild.5?repository_url=https://crates.example.com/index/"
        );
        assert_eq!(private.download_url(), None);
    }

    #[test]
    fn a_lockfile_without_a_version_line_is_refused() {
        // Formats 1 and 2 have no version line. Format 1 keeps checksums elsewhere, so
        // reading it as format 3 gave an SBOM without checksums.
        let old = SAMPLE_LOCK_V4.replace("version = 4\n", "");
        assert!(matches!(
            DependencyGraph::from_lock_str(&old),
            Err(LockfileError::LegacyVersion)
        ));
    }

    #[test]
    fn a_dependency_that_is_not_listed_is_an_error() {
        let damaged = SAMPLE_LOCK_V4.replace("name = \"serde\"", "name = \"serde_x\"");
        assert!(matches!(
            DependencyGraph::from_lock_str(&damaged),
            Err(LockfileError::UnknownDependency { .. })
        ));
    }

    fn write(dir: &Path, rel: &str, text: &str) {
        let path = dir.join(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    const REGISTRY: &str = "source = \"registry+https://github.com/rust-lang/crates.io-index\"";

    #[test]
    fn crates_needed_only_by_tests_are_marked() {
        let tmp = tempfile::tempdir().unwrap();
        write(
            tmp.path(),
            "Cargo.toml",
            "[workspace]\nmembers = [\"crates/fw-*\"]\nexclude = [\"crates/fw-old\"]\n\
             [workspace.package]\nlicense = \"MIT/Apache-2.0\"\n\
             [workspace.dependencies]\nhelper = { path = \"tools/helper\" }\n",
        );
        write(
            tmp.path(),
            "crates/fw-app/Cargo.toml",
            "[package]\nname = \"app\"\nversion = \"1.0.0\"\nlicense.workspace = true\n\
             [dependencies]\nrenamed = { package = \"crc\", version = \"3\" }\n\
             [dev-dependencies]\nproptest = \"1\"\ncrc = \"3\"\nhelper.workspace = true\n\
             [target.'cfg(windows)'.build-dependencies]\ncc = \"1\"\n",
        );
        write(tmp.path(), "crates/fw-old/Cargo.toml", "not a manifest");
        write(
            tmp.path(),
            "tools/helper/Cargo.toml",
            "[package]\nname = \"helper\"\nversion = \"1.0.0\"\nlicense = \"MIT\"\n",
        );
        let external = |name: &str, deps: &str| {
            format!("[[package]]\nname = \"{name}\"\nversion = \"3.0.0\"\n{REGISTRY}\n{deps}\n")
        };
        write(
            tmp.path(),
            "Cargo.lock",
            &[
                "version = 4\n".to_string(),
                "[[package]]\nname = \"app\"\nversion = \"1.0.0\"\n\
                 dependencies = [\"cc\", \"crc\", \"helper\", \"proptest\"]\n"
                    .to_string(),
                "[[package]]\nname = \"helper\"\nversion = \"1.0.0\"\n".to_string(),
                external("cc", ""),
                external("crc", ""),
                external("proptest", "dependencies = [\"crc\", \"rand\"]"),
                external("rand", ""),
            ]
            .join("\n"),
        );
        let graph = DependencyGraph::from_project_dir(tmp.path()).unwrap();
        let dev_only: Vec<&str> = graph
            .packages
            .iter()
            .filter(|p| p.dev_only)
            .map(|p| p.name.as_str())
            .collect();
        assert_eq!(dev_only, ["proptest", "rand"]);
        let app = graph.find_by_name("app")[0];
        assert_eq!(app.license.as_deref(), Some("MIT OR Apache-2.0"));
        // Not a workspace member, but found through the path dependency.
        assert_eq!(
            graph.find_by_name("helper")[0].license.as_deref(),
            Some("MIT")
        );
        assert_eq!(graph.root_version.as_deref(), Some("1.0.0"));
        assert_eq!(graph.root_key, None);
    }

    #[test]
    fn an_out_of_date_lockfile_is_an_error() {
        let tmp = tempfile::tempdir().unwrap();
        write(tmp.path(), "Cargo.toml", "[package]\nname = \"renamed\"\n");
        write(tmp.path(), "Cargo.lock", SAMPLE_LOCK_V4);
        assert!(matches!(
            DependencyGraph::from_project_dir(tmp.path()),
            Err(LockfileError::RootNotLocked(name)) if name == "renamed"
        ));
    }
}
