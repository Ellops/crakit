//! Deterministic `CycloneDX` 1.5 and SPDX 2.3 JSON SBOM generators.
//!
//! No timestamps or random UUIDs are embedded in the default deterministic mode, so two builds
//! from the same `Cargo.lock` yield byte-identical SBOM JSON files.

use std::collections::BTreeMap;

use serde_json::{json, Value};
use uuid::Uuid;

use crate::lockfile::DependencyGraph;

/// Fixed namespace UUID used to derive deterministic `CycloneDX` serial numbers.
const CRAKIT_UUID_NAMESPACE: Uuid = Uuid::from_bytes([
    0x6e, 0x91, 0x7b, 0x24, 0x5c, 0x3a, 0x4f, 0x18, 0x9d, 0x42, 0x0a, 0x6b, 0x11, 0x8e, 0x7c, 0x01,
]);

/// Supported SBOM output formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SbomFormat {
    /// `CycloneDX` JSON 1.5 (widely accepted by EU CRA tooling and dependency trackers).
    CycloneDx,
    /// SPDX JSON 2.3 (ISO/IEC 5962).
    Spdx,
}

/// Optional metadata stamped into generated SBOMs.
#[derive(Debug, Clone, Default)]
pub struct SbomOptions {
    /// Optional explicit RFC 3339 timestamp; omitted when `None` for reproducible builds.
    pub timestamp: Option<String>,
    /// Optional supplier or manufacturer name.
    pub supplier: Option<String>,
    /// Optional tool version override.
    pub tool_version: Option<String>,
}

/// Generates a deterministic SBOM document in the requested format as pretty JSON.
#[must_use]
pub fn render_sbom(graph: &DependencyGraph, format: SbomFormat, opts: &SbomOptions) -> Value {
    match format {
        SbomFormat::CycloneDx => build_cyclonedx(graph, opts),
        SbomFormat::Spdx => build_spdx(graph, opts),
    }
}

/// Generates a deterministic `CycloneDX` 1.5 JSON document.
#[allow(clippy::too_many_lines)]
#[must_use]
pub fn build_cyclonedx(graph: &DependencyGraph, opts: &SbomOptions) -> Value {
    let tool_ver = opts
        .tool_version
        .as_deref()
        .unwrap_or(env!("CARGO_PKG_VERSION"));
    let root_ref = format!("pkg:cargo/{}@{}", graph.root_name, graph.root_version);

    let key_to_ref: BTreeMap<String, String> = graph
        .packages
        .iter()
        .map(|p| (p.key(), cyclonedx_bom_ref(p)))
        .collect();

    let serial_seed = format!(
        "cyclonedx:{}:{}:{}",
        graph.root_name,
        graph.root_version,
        graph
            .packages
            .iter()
            .map(crate::lockfile::LockedPackage::key)
            .collect::<Vec<_>>()
            .join("|")
    );
    let serial = format!(
        "urn:uuid:{}",
        Uuid::new_v5(&CRAKIT_UUID_NAMESPACE, serial_seed.as_bytes())
    );

    let mut metadata_component = json!({
        "type": "application",
        "bom-ref": root_ref,
        "name": graph.root_name,
        "version": graph.root_version,
        "purl": root_ref,
    });
    if let Some(lic) = &graph.root_license {
        metadata_component["licenses"] = json!([{ "expression": lic }]);
    }
    if let Some(sup) = &opts.supplier {
        metadata_component["supplier"] = json!({ "name": sup });
    }

    let mut metadata = json!({
        "tools": [
            {
                "vendor": "crakit",
                "name": "crakit",
                "version": tool_ver
            }
        ],
        "component": metadata_component,
    });
    if let Some(ts) = &opts.timestamp {
        metadata["timestamp"] = Value::String(ts.clone());
    }

    let mut components = Vec::with_capacity(graph.packages.len());
    let mut dependencies = Vec::with_capacity(graph.packages.len() + 1);

    for pkg in &graph.packages {
        let bom_ref = cyclonedx_bom_ref(pkg);
        let mut comp = json!({
            "type": "library",
            "bom-ref": bom_ref,
            "name": pkg.name,
            "version": pkg.version,
            "purl": pkg.purl(),
            "scope": "required",
        });
        if let Some(checksum) = &pkg.checksum {
            comp["hashes"] = json!([{
                "alg": "SHA-256",
                "content": checksum
            }]);
        }
        if let Some(lic) = &pkg.license {
            comp["licenses"] = json!([{ "expression": lic }]);
        }
        if let Some(desc) = &pkg.description {
            comp["description"] = Value::String(desc.clone());
        }
        if let Some(uri) = pkg.source.uri() {
            comp["externalReferences"] = json!([{
                "type": if uri.starts_with("git+") { "vcs" } else { "distribution" },
                "url": uri
            }]);
        }
        components.push(comp);

        let depends_on: Vec<String> = pkg
            .dependencies
            .iter()
            .filter_map(|k| key_to_ref.get(k).cloned())
            .collect();
        dependencies.push(json!({
            "ref": bom_ref,
            "dependsOn": depends_on,
        }));
    }

    json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": serial,
        "version": 1,
        "metadata": metadata,
        "components": components,
        "dependencies": dependencies,
    })
}

/// Generates a deterministic SPDX 2.3 JSON document.
#[allow(clippy::too_many_lines)]
#[must_use]
pub fn build_spdx(graph: &DependencyGraph, opts: &SbomOptions) -> Value {
    let tool_ver = opts
        .tool_version
        .as_deref()
        .unwrap_or(env!("CARGO_PKG_VERSION"));
    let doc_seed = format!(
        "spdx:{}:{}:{}",
        graph.root_name,
        graph.root_version,
        graph
            .packages
            .iter()
            .map(crate::lockfile::LockedPackage::key)
            .collect::<Vec<_>>()
            .join("|")
    );
    let doc_uuid = Uuid::new_v5(&CRAKIT_UUID_NAMESPACE, doc_seed.as_bytes());
    let namespace = format!(
        "https://spdx.org/spdxdocs/{}-{}-{doc_uuid}",
        sanitize_spdx_id(&graph.root_name),
        sanitize_spdx_id(&graph.root_version)
    );

    let key_to_spdx: BTreeMap<String, String> = graph
        .packages
        .iter()
        .enumerate()
        .map(|(idx, p)| {
            let id = format!(
                "SPDXRef-Pkg-{}-{}-{}",
                idx + 1,
                sanitize_spdx_id(&p.name),
                sanitize_spdx_id(&p.version)
            );
            (p.key(), id)
        })
        .collect();

    let mut packages = Vec::with_capacity(graph.packages.len() + 1);
    let mut relationships = Vec::new();

    let root_spdx_id = "SPDXRef-Root".to_string();
    let mut root_pkg = json!({
        "name": graph.root_name,
        "SPDXID": root_spdx_id,
        "versionInfo": graph.root_version,
        "downloadLocation": "NOASSERTION",
        "filesAnalyzed": false,
        "licenseDeclared": graph.root_license.as_deref().unwrap_or("NOASSERTION"),
        "licenseConcluded": "NOASSERTION",
        "primaryPackagePurpose": "APPLICATION",
        "externalRefs": [{
            "referenceCategory": "PACKAGE-MANAGER",
            "referenceType": "purl",
            "referenceLocator": format!("pkg:cargo/{}@{}", graph.root_name, graph.root_version)
        }]
    });
    if let Some(sup) = &opts.supplier {
        root_pkg["supplier"] = Value::String(format!("Organization: {sup}"));
    }
    packages.push(root_pkg);
    relationships.push(json!({
        "spdxElementId": "SPDXRef-DOCUMENT",
        "relationshipType": "DESCRIBES",
        "relatedSpdxElement": root_spdx_id
    }));

    for pkg in &graph.packages {
        let spdx_id = key_to_spdx[&pkg.key()].clone();
        let download_location = pkg.source.uri().unwrap_or("NOASSERTION");
        let mut entry = json!({
            "name": pkg.name,
            "SPDXID": spdx_id,
            "versionInfo": pkg.version,
            "downloadLocation": download_location,
            "filesAnalyzed": false,
            "licenseDeclared": pkg.license.as_deref().unwrap_or("NOASSERTION"),
            "licenseConcluded": "NOASSERTION",
            "externalRefs": [{
                "referenceCategory": "PACKAGE-MANAGER",
                "referenceType": "purl",
                "referenceLocator": pkg.purl()
            }]
        });
        if let Some(checksum) = &pkg.checksum {
            entry["checksums"] = json!([{
                "algorithm": "SHA256",
                "checksumValue": checksum
            }]);
        }
        packages.push(entry);

        if pkg.source.is_local() {
            relationships.push(json!({
                "spdxElementId": root_spdx_id,
                "relationshipType": "CONTAINS",
                "relatedSpdxElement": spdx_id
            }));
        }
        for dep in &pkg.dependencies {
            if let Some(dep_id) = key_to_spdx.get(dep) {
                relationships.push(json!({
                    "spdxElementId": spdx_id,
                    "relationshipType": "DEPENDS_ON",
                    "relatedSpdxElement": dep_id
                }));
            }
        }
    }

    let created = opts.timestamp.as_deref().unwrap_or("1970-01-01T00:00:00Z");

    json!({
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": format!("{}-{}", graph.root_name, graph.root_version),
        "documentNamespace": namespace,
        "creationInfo": {
            "created": created,
            "creators": [format!("Tool: crakit-{tool_ver}")],
        },
        "packages": packages,
        "relationships": relationships,
    })
}

fn cyclonedx_bom_ref(pkg: &crate::lockfile::LockedPackage) -> String {
    match &pkg.source {
        crate::lockfile::PackageSource::Registry(_) | crate::lockfile::PackageSource::Git(_) => {
            pkg.purl()
        }
        crate::lockfile::PackageSource::Local => {
            format!("pkg:cargo/{}@{}?local=true", pkg.name, pkg.version)
        }
    }
}

fn sanitize_spdx_id(raw: &str) -> String {
    raw.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '.' {
                c
            } else {
                '-'
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOCK: &str = r#"
version = 4

[[package]]
name = "sensor-fw"
version = "1.0.0"
dependencies = ["crc 3.4.0"]

[[package]]
name = "crc"
version = "3.4.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
"#;

    #[test]
    fn cyclonedx_is_byte_deterministic() {
        let graph = DependencyGraph::from_lock_str(LOCK).unwrap();
        let opts = SbomOptions::default();
        let a = serde_json::to_string_pretty(&build_cyclonedx(&graph, &opts)).unwrap();
        let b = serde_json::to_string_pretty(&build_cyclonedx(&graph, &opts)).unwrap();
        assert_eq!(a, b);

        let parsed: Value = serde_json::from_str(&a).unwrap();
        assert_eq!(parsed["bomFormat"], "CycloneDX");
        assert_eq!(parsed["specVersion"], "1.5");
        assert_eq!(parsed["components"].as_array().unwrap().len(), 2);
        assert_eq!(parsed["dependencies"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn spdx_contains_root_and_dependency_edges() {
        let graph = DependencyGraph::from_lock_str(LOCK).unwrap();
        let spdx = build_spdx(&graph, &SbomOptions::default());
        assert_eq!(spdx["spdxVersion"], "SPDX-2.3");
        assert_eq!(spdx["dataLicense"], "CC0-1.0");
        assert_eq!(spdx["packages"].as_array().unwrap().len(), 3);
        let rels = spdx["relationships"].as_array().unwrap();
        assert!(rels.iter().any(|r| r["relationshipType"] == "DESCRIBES"));
        assert!(rels.iter().any(|r| r["relationshipType"] == "CONTAINS"));
        assert!(rels.iter().any(|r| r["relationshipType"] == "DEPENDS_ON"));
    }
}
