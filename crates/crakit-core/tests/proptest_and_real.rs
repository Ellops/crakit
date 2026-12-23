use std::path::Path;

use crakit_core::bundle::{
    digest_file, verify_bundle, write_signed_bundle, BundleError, ReleaseManifest,
    ReleaseSigningKey,
};
use crakit_core::lockfile::DependencyGraph;
use crakit_core::sbom::{build_cyclonedx, build_spdx, SbomOptions};
use crakit_core::vex::VexDocument;
use proptest::prelude::*;

proptest! {
    #[test]
    fn manifest_signature_rejects_any_single_bit_flip(
        payload in proptest::collection::vec(any::<u8>(), 1..512),
        flip_idx in 0usize..512,
        bit in 0u8..8,
    ) {
        let sk = ReleaseSigningKey::generate();
        let vk = sk.verifying_key();
        let sig = sk.sign_manifest(&payload);
        prop_assert!(vk.verify_manifest(&payload, &sig).is_ok());

        let mut tampered = payload.clone();
        let idx = flip_idx % tampered.len();
        tampered[idx] ^= 1u8 << bit;
        prop_assert!(matches!(
            vk.verify_manifest(&tampered, &sig),
            Err(BundleError::BadSignature)
        ));
    }

    #[test]
    fn cyclonedx_and_spdx_are_always_deterministic(
        name in "[a-z][a-z0-9_-]{1,20}",
        major in 0u32..10,
        minor in 0u32..20,
        patch in 0u32..50,
    ) {
        let lock = format!(
            "version = 4\n\n[[package]]\nname = \"{name}\"\nversion = \"{major}.{minor}.{patch}\"\n"
        );
        let graph = DependencyGraph::from_lock_str(&lock).unwrap();
        let opts = SbomOptions::default();

        let cdx1 = serde_json::to_string(&build_cyclonedx(&graph, &opts)).unwrap();
        let cdx2 = serde_json::to_string(&build_cyclonedx(&graph, &opts)).unwrap();
        prop_assert_eq!(cdx1, cdx2);

        let spdx1 = serde_json::to_string(&build_spdx(&graph, &opts)).unwrap();
        let spdx2 = serde_json::to_string(&build_spdx(&graph, &opts)).unwrap();
        prop_assert_eq!(spdx1, spdx2);
    }
}

#[test]
fn self_lockfile_produces_valid_cyclonedx_and_spdx() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = manifest_dir.parent().unwrap().parent().unwrap();
    let graph = DependencyGraph::from_project_dir(workspace_root).unwrap();
    assert!(graph.packages.len() >= 100);
    assert!(graph.workspace_members.contains(&"crakit-core".to_string()));
    assert!(graph.workspace_members.contains(&"crakit-cli".to_string()));

    let cdx = build_cyclonedx(&graph, &SbomOptions::default());
    let shipped = graph.shipped().count();
    assert!(
        shipped < graph.packages.len(),
        "proptest is used only by tests"
    );
    assert_eq!(cdx["components"].as_array().unwrap().len(), shipped);

    let spdx = build_spdx(&graph, &SbomOptions::default());
    assert_eq!(spdx["packages"].as_array().unwrap().len(), shipped + 1);
}

#[test]
fn the_example_vex_document_is_valid() {
    let example = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/openvex.json");
    VexDocument::from_file(&example).unwrap();
}

#[test]
fn full_bundle_rejects_missing_and_corrupted_sbom() {
    let tmp = tempfile::tempdir().unwrap();
    let fw = tmp.path().join("app.bin");
    let sbom = tmp.path().join("sbom.cyclonedx.json");
    std::fs::write(&fw, b"\xE9dummy-firmware-bytes").unwrap();
    std::fs::write(&sbom, b"{\"bomFormat\":\"CycloneDX\"}").unwrap();

    let key = ReleaseSigningKey::generate();
    let vk = key.verifying_key();
    let manifest = ReleaseManifest {
        schema_version: 1,
        product: "field-node".into(),
        version: "0.4.0".into(),
        supplier: None,
        hw_rev: Some(1),
        support_until: Some("2029-12-31".into()),
        security_contact: None,
        git_commit: None,
        created_at: "2026-12-20T11:25:00Z".into(),
        signing_pubkey_hex: vk.to_hex(),
        tgwpkg: None,
        checks_passed: true,
        files: vec![
            digest_file(&fw, "app.bin", "artifact").unwrap(),
            digest_file(&sbom, "sbom.cyclonedx.json", "sbom_cyclonedx").unwrap(),
        ],
    };
    write_signed_bundle(tmp.path(), &manifest, &key).unwrap();
    assert!(verify_bundle(tmp.path(), &vk).is_ok());

    std::fs::write(&sbom, b"{\"bomFormat\":\"CycloneDX\",\"extra\":1}").unwrap();
    assert!(matches!(
        verify_bundle(tmp.path(), &vk),
        Err(BundleError::HashMismatch { .. })
    ));

    std::fs::remove_file(&sbom).unwrap();
    assert!(matches!(
        verify_bundle(tmp.path(), &vk),
        Err(BundleError::MissingFile(_))
    ));
}
