//! `CycloneDX` 1.6 and SPDX 2.3 JSON SBOMs.
//!
//! The same `Cargo.lock`, manifests and [`SbomOptions`] always give the same bytes: nothing
//! random goes in, and a timestamp only if the caller passes one.

use std::collections::BTreeMap;

use serde_json::{json, Value};
use uuid::Uuid;

use crate::lockfile::{percent_encode, DependencyGraph, LockedPackage, PackageSource};

/// Fixed namespace UUID used to derive document identifiers from the content.
const CRAKIT_UUID_NAMESPACE: Uuid = Uuid::from_bytes([
    0x6e, 0x91, 0x7b, 0x24, 0x5c, 0x3a, 0x4f, 0x18, 0x9d, 0x42, 0x0a, 0x6b, 0x11, 0x8e, 0x7c, 0x01,
]);

/// Supported SBOM output formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SbomFormat {
    /// `CycloneDX` JSON 1.6.
    CycloneDx,
    /// SPDX JSON 2.3.
    Spdx,
}

/// Optional metadata written into SBOMs.
#[derive(Debug, Clone, Default)]
pub struct SbomOptions {
    /// RFC 3339 timestamp. Without it, `CycloneDX` has none and SPDX, where the field is
    /// mandatory, says 1970-01-01.
    pub timestamp: Option<String>,
    /// Supplier or manufacturer name.
    pub supplier: Option<String>,
}

/// Generates an SBOM of what the product contains. Test-only crates are left out.
#[must_use]
pub fn render_sbom(graph: &DependencyGraph, format: SbomFormat, opts: &SbomOptions) -> Value {
    match format {
        SbomFormat::CycloneDx => build_cyclonedx(graph, opts),
        SbomFormat::Spdx => build_spdx(graph, opts),
    }
}

/// `pkg:cargo/...` for a root package. A workspace without one is not a crate, so it gets
/// `pkg:generic/...`.
fn root_purl(graph: &DependencyGraph) -> String {
    if let Some(root) = root_package(graph) {
        return root.purl();
    }
    let name = percent_encode(&graph.root_name, b"");
    match &graph.root_version {
        Some(version) => format!("pkg:generic/{name}@{}", percent_encode(version, b"")),
        None => format!("pkg:generic/{name}"),
    }
}

fn root_package(graph: &DependencyGraph) -> Option<&LockedPackage> {
    let key = graph.root_key.as_ref()?;
    graph.packages.iter().find(|p| &p.key() == key)
}

/// The shipped packages other than the root itself.
fn components(graph: &DependencyGraph) -> impl Iterator<Item = &LockedPackage> {
    graph
        .shipped()
        .filter(|p| graph.root_key.as_ref() != Some(&p.key()))
}

/// Keys the root depends on: its own dependencies, or the members of a workspace.
fn root_dependencies(graph: &DependencyGraph) -> Vec<String> {
    root_package(graph).map_or_else(
        || {
            graph
                .packages
                .iter()
                .filter(|p| p.source.is_local())
                .map(LockedPackage::key)
                .collect()
        },
        |root| root.dependencies.clone(),
    )
}

/// Derives a UUID from everything the document says.
fn content_uuid(document: &Value) -> Uuid {
    Uuid::new_v5(&CRAKIT_UUID_NAMESPACE, document.to_string().as_bytes())
}

/// Generates a `CycloneDX` 1.6 JSON document.
#[must_use]
pub fn build_cyclonedx(graph: &DependencyGraph, opts: &SbomOptions) -> Value {
    let root_ref = root_purl(graph);
    let mut refs: BTreeMap<String, String> =
        components(graph).map(|p| (p.key(), bom_ref(p))).collect();
    if let Some(key) = &graph.root_key {
        refs.insert(key.clone(), root_ref.clone());
    }

    let mut root = json!({
        "type": "application",
        "bom-ref": root_ref,
        "name": graph.root_name,
        "purl": root_ref,
    });
    if let Some(version) = &graph.root_version {
        root["version"] = json!(version);
    }
    if let Some(license) = &graph.root_license {
        root["licenses"] = json!([{ "expression": license }]);
    }
    if let Some(supplier) = &opts.supplier {
        root["supplier"] = json!({ "name": supplier });
    }
    let mut metadata = json!({
        // Made from the lockfile, before the product is built.
        "lifecycles": [{ "phase": "pre-build" }],
        "tools": { "components": [{
            "type": "application",
            "name": "crakit",
            "version": env!("CARGO_PKG_VERSION"),
        }]},
        "component": root,
    });
    if let Some(timestamp) = &opts.timestamp {
        metadata["timestamp"] = json!(timestamp);
    }

    let depends_on = |keys: &[String]| -> Vec<&String> {
        let mut found: Vec<&String> = keys.iter().filter_map(|k| refs.get(k)).collect();
        found.sort();
        found
    };
    let mut parts = Vec::new();
    let mut dependencies = vec![json!({
        "ref": root_ref,
        "dependsOn": depends_on(&root_dependencies(graph)),
    })];
    for pkg in components(graph) {
        parts.push(cyclonedx_component(pkg));
        dependencies.push(json!({
            "ref": bom_ref(pkg),
            "dependsOn": depends_on(&pkg.dependencies),
        }));
    }

    let mut bom = json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": metadata,
        "components": parts,
        "dependencies": dependencies,
    });
    bom["serialNumber"] = json!(content_uuid(&bom).urn().to_string());
    bom
}

fn cyclonedx_component(pkg: &LockedPackage) -> Value {
    let mut component = json!({
        "type": "library",
        "bom-ref": bom_ref(pkg),
        "name": pkg.name,
        "version": pkg.version,
        "purl": pkg.purl(),
    });
    if let Some(checksum) = &pkg.checksum {
        component["hashes"] = json!([{ "alg": "SHA-256", "content": checksum }]);
    }
    if let Some(license) = &pkg.license {
        component["licenses"] = json!([{ "expression": license }]);
    }
    if let Some(description) = &pkg.description {
        component["description"] = json!(description);
    }
    if let Some(url) = pkg.download_url() {
        let kind = match pkg.source {
            PackageSource::Git(_) => "vcs",
            _ => "distribution",
        };
        component["externalReferences"] = json!([{ "type": kind, "url": url }]);
    }
    component
}

/// Generates an SPDX 2.3 JSON document.
#[must_use]
pub fn build_spdx(graph: &DependencyGraph, opts: &SbomOptions) -> Value {
    const ROOT_ID: &str = "SPDXRef-Root";
    let mut ids: BTreeMap<String, String> = components(graph)
        .enumerate()
        .map(|(i, p)| {
            let id = format!("SPDXRef-Pkg-{}-{}-{}", i + 1, p.name, p.version);
            (p.key(), spdx_id(&id))
        })
        .collect();
    if let Some(key) = &graph.root_key {
        ids.insert(key.clone(), ROOT_ID.to_string());
    }
    let relationship = |from: &str, kind: &str, to: &str| json!({ "spdxElementId": from, "relationshipType": kind, "relatedSpdxElement": to });

    let mut root = spdx_package(
        ROOT_ID,
        &graph.root_name,
        graph.root_license.as_ref(),
        &root_purl(graph),
    );
    root["primaryPackagePurpose"] = json!("APPLICATION");
    if let Some(version) = &graph.root_version {
        root["versionInfo"] = json!(version);
    }
    if let Some(supplier) = &opts.supplier {
        root["supplier"] = json!(format!("Organization: {supplier}"));
    }
    let mut packages = vec![root];
    let mut relationships = vec![relationship("SPDXRef-DOCUMENT", "DESCRIBES", ROOT_ID)];
    let link = if graph.root_key.is_some() {
        "DEPENDS_ON"
    } else {
        "CONTAINS"
    };
    for id in root_dependencies(graph).iter().filter_map(|k| ids.get(k)) {
        relationships.push(relationship(ROOT_ID, link, id));
    }

    for pkg in components(graph) {
        let id = &ids[&pkg.key()];
        let mut entry = spdx_package(id, &pkg.name, pkg.license.as_ref(), &pkg.purl());
        entry["versionInfo"] = json!(pkg.version);
        if let Some(url) = pkg.download_url() {
            entry["downloadLocation"] = json!(url);
        }
        if let Some(checksum) = &pkg.checksum {
            entry["checksums"] = json!([{ "algorithm": "SHA256", "checksumValue": checksum }]);
        }
        packages.push(entry);
        for dep in pkg.dependencies.iter().filter_map(|k| ids.get(k)) {
            relationships.push(relationship(id, "DEPENDS_ON", dep));
        }
    }

    let title = match &graph.root_version {
        Some(version) => format!("{}-{version}", graph.root_name),
        None => graph.root_name.clone(),
    };
    let mut document = json!({
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": title,
        "creationInfo": {
            "created": opts.timestamp.as_deref().unwrap_or("1970-01-01T00:00:00Z"),
            "creators": [concat!("Tool: crakit-", env!("CARGO_PKG_VERSION"))],
        },
        "packages": packages,
        "relationships": relationships,
    });
    document["documentNamespace"] = json!(format!(
        "https://spdx.org/spdxdocs/{}-{}",
        spdx_id(&title),
        content_uuid(&document)
    ));
    document
}

fn spdx_package(id: &str, name: &str, license: Option<&String>, purl: &str) -> Value {
    json!({
        "SPDXID": id,
        "name": name,
        "downloadLocation": "NOASSERTION",
        "filesAnalyzed": false,
        "licenseDeclared": license.map_or("NOASSERTION", String::as_str),
        "licenseConcluded": "NOASSERTION",
        "copyrightText": "NOASSERTION",
        "externalRefs": [{
            "referenceCategory": "PACKAGE-MANAGER",
            "referenceType": "purl",
            "referenceLocator": purl,
        }],
    })
}

/// A local crate and a crates.io crate can have the same name and version.
fn bom_ref(pkg: &LockedPackage) -> String {
    if pkg.source.is_local() {
        format!("{}#local", pkg.purl())
    } else {
        pkg.purl()
    }
}

/// SPDX identifiers allow letters, digits, `-` and `.`.
fn spdx_id(raw: &str) -> String {
    raw.chars()
        .map(|c| match c {
            'a'..='z' | 'A'..='Z' | '0'..='9' | '-' | '.' => c,
            _ => '-',
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const PACKAGE: &str = r#"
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

    fn workspace() -> DependencyGraph {
        let lock = format!("{PACKAGE}\n[[package]]\nname = \"crc\"\nversion = \"3.4.0\"\n");
        DependencyGraph::from_lock_str(&lock.replace(
            r#"["crc 3.4.0"]"#,
            r#"["crc 3.4.0 (registry+https://github.com/rust-lang/crates.io-index)"]"#,
        ))
        .unwrap()
    }

    #[test]
    fn a_root_package_is_the_subject_and_not_a_component() {
        let graph = DependencyGraph::from_lock_str(PACKAGE).unwrap();
        let bom = build_cyclonedx(&graph, &SbomOptions::default());
        assert_eq!(bom["specVersion"], "1.6");
        let root = &bom["metadata"]["component"];
        assert_eq!(root["purl"], "pkg:cargo/sensor-fw@1.0.0");
        assert_eq!(bom["components"].as_array().unwrap().len(), 1);
        assert_eq!(bom["dependencies"][0]["ref"], root["bom-ref"]);
        assert_eq!(
            bom["dependencies"][0]["dependsOn"],
            json!(["pkg:cargo/crc@3.4.0"])
        );
        assert_eq!(
            bom["components"][0]["externalReferences"][0]["url"],
            "https://static.crates.io/crates/crc/crc-3.4.0.crate"
        );
        assert!(bom["metadata"].get("timestamp").is_none());
    }

    #[test]
    fn a_workspace_root_links_to_its_members() {
        // The local `crc` has the name and version of the crates.io one.
        let graph = workspace();
        let bom = build_cyclonedx(&graph, &SbomOptions::default());
        assert_eq!(
            bom["metadata"]["component"]["purl"],
            "pkg:generic/workspace"
        );
        assert_eq!(
            bom["dependencies"][0]["dependsOn"],
            json!([
                "pkg:cargo/crc@3.4.0#local",
                "pkg:cargo/sensor-fw@1.0.0#local"
            ])
        );
        let mut refs: Vec<&str> = bom["components"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c["bom-ref"].as_str().unwrap())
            .collect();
        refs.sort_unstable();
        refs.dedup();
        assert_eq!(refs.len(), 3);
    }

    #[test]
    fn spdx_links_the_document_to_every_package() {
        let graph = DependencyGraph::from_lock_str(PACKAGE).unwrap();
        let spdx = build_spdx(&graph, &SbomOptions::default());
        let packages = spdx["packages"].as_array().unwrap();
        assert_eq!(packages.len(), 2);
        assert_eq!(
            packages[1]["downloadLocation"],
            "https://static.crates.io/crates/crc/crc-3.4.0.crate"
        );
        let kinds: Vec<&str> = spdx["relationships"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["relationshipType"].as_str().unwrap())
            .collect();
        assert_eq!(kinds, ["DESCRIBES", "DEPENDS_ON"]);

        let spdx = build_spdx(&workspace(), &SbomOptions::default());
        let contains = |r: &&Value| r["relationshipType"] == "CONTAINS";
        let relationships = spdx["relationships"].as_array().unwrap();
        assert_eq!(relationships.iter().filter(contains).count(), 2);
    }

    #[test]
    fn the_identifier_changes_with_the_content() {
        let graph = DependencyGraph::from_lock_str(PACKAGE).unwrap();
        let plain = SbomOptions::default();
        let named = SbomOptions {
            supplier: Some("Example".into()),
            ..SbomOptions::default()
        };
        for (format, id) in [
            (SbomFormat::CycloneDx, "serialNumber"),
            (SbomFormat::Spdx, "documentNamespace"),
        ] {
            let first = render_sbom(&graph, format, &plain);
            assert_eq!(first, render_sbom(&graph, format, &plain));
            assert_ne!(first[id], render_sbom(&graph, format, &named)[id]);
        }
    }
}
