//! Ed25519-signed release attestation bundle (`cra-manifest.json` + `cra-manifest.sig`).

use std::collections::BTreeSet;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::tgwpkg::TgwPkgMetadata;

/// Domain prefix prepended before Ed25519 signing to prevent cross-protocol replay.
pub const MANIFEST_DOMAIN: &[u8] = b"CRAKIT-MANIFEST-V1\n";
/// Value of `schema_version` in the manifest.
pub const MANIFEST_VERSION: u32 = 1;
/// Filename of the signed JSON manifest inside a release bundle directory.
pub const MANIFEST_FILE: &str = "cra-manifest.json";
/// Filename of the hex-encoded Ed25519 signature inside a release bundle directory.
pub const SIGNATURE_FILE: &str = "cra-manifest.sig";

/// Errors raised while generating or verifying Ed25519 keys and release bundles.
#[derive(Debug, Error)]
pub enum BundleError {
    /// Disk I/O failure.
    #[error("failed to access {path}: {source}")]
    Io {
        /// File path.
        path: PathBuf,
        /// Underlying OS error.
        #[source]
        source: std::io::Error,
    },
    /// Invalid JSON manifest.
    #[error("failed to parse manifest JSON: {0}")]
    Json(#[from] serde_json::Error),
    /// Invalid hex encoding in key or signature.
    #[error("invalid hex encoding: {0}")]
    Hex(#[from] hex::FromHexError),
    /// Key length or Ed25519 curve point invalid.
    #[error("invalid Ed25519 key: {0}")]
    InvalidKey(String),
    /// Signature bytes invalid or verification failed.
    #[error("Ed25519 signature verification failed")]
    BadSignature,
    /// A file referenced by the manifest is missing on disk.
    #[error("bundle file missing: {0}")]
    MissingFile(String),
    /// A file hash on disk no longer matches the signed manifest.
    #[error("SHA-256 mismatch for {file}: expected {expected}, got {actual}")]
    HashMismatch {
        /// Relative filename inside the bundle.
        file: String,
        /// Signed expected SHA-256 hex digest.
        expected: String,
        /// Actual SHA-256 hex digest on disk.
        actual: String,
    },
    /// A file is in the bundle folder, but not in the signed manifest.
    #[error("{0} is not in the signed manifest")]
    UnlistedFile(String),
    /// The manifest was written by a newer version.
    #[error("unsupported manifest version {0}")]
    UnsupportedManifest(u32),
    /// Bundle path contains unsafe traversal components.
    #[error("unsafe relative path in manifest: {0}")]
    UnsafePath(String),
}

/// Redacted wrapper holding an Ed25519 release signing key.
#[derive(Clone)]
pub struct ReleaseSigningKey(SigningKey);

impl fmt::Debug for ReleaseSigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "ReleaseSigningKey(pub={}...)",
            &hex::encode(self.0.verifying_key().as_bytes())[..12]
        )
    }
}

impl ReleaseSigningKey {
    /// Generates a new key from the random numbers of the operating system.
    ///
    /// # Panics
    /// If the operating system has none. A weak key would be worse.
    #[must_use]
    pub fn generate() -> Self {
        let mut secret = [0; 32];
        getrandom::fill(&mut secret).expect("the operating system gives random numbers");
        Self(SigningKey::from_bytes(&secret))
    }

    /// Loads a 32-byte signing key encoded as 64 hex characters (ignoring whitespace).
    ///
    /// # Errors
    /// Returns [`BundleError`] if the hex length is wrong.
    pub fn from_hex(text: &str) -> Result<Self, BundleError> {
        let bytes = hex::decode(text.trim())?;
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| BundleError::InvalidKey("expected 32-byte (64-hex) signing key".into()))?;
        Ok(Self(SigningKey::from_bytes(&arr)))
    }

    /// Encodes the signing key as 64 lowercase hex characters.
    #[must_use]
    pub fn to_hex(&self) -> String {
        hex::encode(self.0.to_bytes())
    }

    /// Returns the paired Ed25519 verifying key.
    #[must_use]
    pub fn verifying_key(&self) -> ReleaseVerifyingKey {
        ReleaseVerifyingKey(self.0.verifying_key())
    }

    /// Signs `manifest_bytes` with domain separation and returns the hex-encoded 64-byte signature.
    #[must_use]
    pub fn sign_manifest(&self, manifest_bytes: &[u8]) -> String {
        let mut msg = Vec::with_capacity(MANIFEST_DOMAIN.len() + manifest_bytes.len());
        msg.extend_from_slice(MANIFEST_DOMAIN);
        msg.extend_from_slice(manifest_bytes);
        hex::encode(self.0.sign(&msg).to_bytes())
    }
}

/// Ed25519 verifying (public) key used for offline bundle checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReleaseVerifyingKey(VerifyingKey);

impl ReleaseVerifyingKey {
    /// Loads a 32-byte Ed25519 public key encoded as 64 hex characters.
    ///
    /// # Errors
    /// Returns [`BundleError`] if hex decoding or curve validation fails.
    pub fn from_hex(text: &str) -> Result<Self, BundleError> {
        let clean = text
            .trim()
            .strip_prefix("verifying_key_hex=")
            .unwrap_or(text.trim());
        let bytes = hex::decode(clean)?;
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| BundleError::InvalidKey("expected 32-byte (64-hex) public key".into()))?;
        let key =
            VerifyingKey::from_bytes(&arr).map_err(|e| BundleError::InvalidKey(e.to_string()))?;
        Ok(Self(key))
    }

    /// Encodes the verifying key as 64 lowercase hex characters.
    #[must_use]
    pub fn to_hex(&self) -> String {
        hex::encode(self.0.as_bytes())
    }

    /// Verifies a domain-separated manifest signature strictly (rejects malleable signatures).
    ///
    /// # Errors
    /// Returns [`BundleError::BadSignature`] on invalid hex, wrong length, or failed check.
    pub fn verify_manifest(&self, manifest_bytes: &[u8], sig_hex: &str) -> Result<(), BundleError> {
        let raw = hex::decode(sig_hex.trim()).map_err(|_| BundleError::BadSignature)?;
        let arr: [u8; 64] = raw.try_into().map_err(|_| BundleError::BadSignature)?;
        let sig = Signature::from_bytes(&arr);
        let mut msg = Vec::with_capacity(MANIFEST_DOMAIN.len() + manifest_bytes.len());
        msg.extend_from_slice(MANIFEST_DOMAIN);
        msg.extend_from_slice(manifest_bytes);
        self.0
            .verify_strict(&msg, &sig)
            .map_err(|_| BundleError::BadSignature)
    }
}

/// Digest entry for one file inside the release bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileDigest {
    /// Relative filename inside the bundle directory.
    pub path: String,
    /// Logical role (`artifact`, `sbom_cyclonedx`, `sbom_spdx`, `vex`, `report`).
    pub role: String,
    /// Size in bytes.
    pub size_bytes: u64,
    /// Lowercase SHA-256 hex digest.
    pub sha256: String,
}

/// Signed release attestation manifest (`cra-manifest.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseManifest {
    /// Envelope schema version.
    pub schema_version: u32,
    /// Product name.
    pub product: String,
    /// Product release version string.
    pub version: String,
    /// Optional supplier name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub supplier: Option<String>,
    /// Optional hardware revision code.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hw_rev: Option<u16>,
    /// Optional security support end date (`YYYY-MM-DD`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub support_until: Option<String>,
    /// Optional vulnerability disclosure contact.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub security_contact: Option<String>,
    /// Optional git commit SHA recorded at build time.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub git_commit: Option<String>,
    /// RFC 3339 timestamp when the bundle was signed.
    pub created_at: String,
    /// Hex-encoded Ed25519 public key corresponding to `cra-manifest.sig`.
    pub signing_pubkey_hex: String,
    /// Optional metadata extracted if the primary artifact is a `TGWPKG01` OTA package.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tgwpkg: Option<TgwPkgMetadata>,
    /// Whether the checks of `crakit check` passed when the release was signed.
    pub checks_passed: bool,
    /// All attested files contained in the bundle directory.
    pub files: Vec<FileDigest>,
}

impl FileDigest {
    /// Describes a file with these contents.
    #[must_use]
    pub fn new(path: &str, role: &str, bytes: &[u8]) -> Self {
        Self {
            path: path.to_string(),
            role: role.to_string(),
            size_bytes: bytes.len() as u64,
            sha256: sha256_hex(bytes),
        }
    }
}

/// Computes the lowercase hex SHA-256 digest of a byte slice.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Computes the SHA-256 digest and byte size for a file on disk.
///
/// # Errors
/// Returns [`BundleError::Io`] if reading fails.
pub fn digest_file(abs_path: &Path, rel_name: &str, role: &str) -> Result<FileDigest, BundleError> {
    let bytes = fs::read(abs_path).map_err(|source| BundleError::Io {
        path: abs_path.to_path_buf(),
        source,
    })?;
    Ok(FileDigest::new(rel_name, role, &bytes))
}

/// Writes `cra-manifest.json` and `cra-manifest.sig` into `bundle_dir`.
///
/// # Errors
/// Returns [`BundleError`] on serialization or disk write failures.
pub fn write_signed_bundle(
    bundle_dir: &Path,
    manifest: &ReleaseManifest,
    signing_key: &ReleaseSigningKey,
) -> Result<(PathBuf, PathBuf), BundleError> {
    fs::create_dir_all(bundle_dir).map_err(|source| BundleError::Io {
        path: bundle_dir.to_path_buf(),
        source,
    })?;
    let manifest_bytes = serde_json::to_vec_pretty(manifest)?;
    let sig_hex = signing_key.sign_manifest(&manifest_bytes);

    let manifest_path = bundle_dir.join(MANIFEST_FILE);
    let sig_path = bundle_dir.join(SIGNATURE_FILE);

    fs::write(&manifest_path, &manifest_bytes).map_err(|source| BundleError::Io {
        path: manifest_path.clone(),
        source,
    })?;
    fs::write(&sig_path, format!("{sig_hex}\n")).map_err(|source| BundleError::Io {
        path: sig_path.clone(),
        source,
    })?;

    Ok((manifest_path, sig_path))
}

/// Verifies a signed release bundle offline against `trusted_key`.
///
/// Checks the Ed25519 signature over the exact manifest bytes, the SHA-256 digest of every
/// file in the manifest, and that the folder holds no other file.
///
/// # Errors
/// Returns [`BundleError`] if the signature is invalid, or a file is missing, changed or not
/// in the manifest.
pub fn verify_bundle(
    bundle_dir: &Path,
    trusted_key: &ReleaseVerifyingKey,
) -> Result<ReleaseManifest, BundleError> {
    let manifest_path = bundle_dir.join(MANIFEST_FILE);
    let sig_path = bundle_dir.join(SIGNATURE_FILE);

    let manifest_bytes = fs::read(&manifest_path).map_err(|source| BundleError::Io {
        path: manifest_path.clone(),
        source,
    })?;
    let sig_hex = fs::read_to_string(&sig_path).map_err(|source| BundleError::Io {
        path: sig_path.clone(),
        source,
    })?;

    trusted_key.verify_manifest(&manifest_bytes, &sig_hex)?;
    let manifest: ReleaseManifest = serde_json::from_slice(&manifest_bytes)?;
    if manifest.schema_version != MANIFEST_VERSION {
        return Err(BundleError::UnsupportedManifest(manifest.schema_version));
    }

    for entry in &manifest.files {
        validate_safe_relpath(&entry.path)?;
        let target = bundle_dir.join(&entry.path);
        if !target.is_file() {
            return Err(BundleError::MissingFile(entry.path.clone()));
        }
        let actual_bytes = fs::read(&target).map_err(|source| BundleError::Io {
            path: target,
            source,
        })?;
        let actual = sha256_hex(&actual_bytes);
        if actual != entry.sha256 {
            return Err(BundleError::HashMismatch {
                file: entry.path.clone(),
                expected: entry.sha256.clone(),
                actual,
            });
        }
    }

    let mut listed: BTreeSet<PathBuf> = manifest
        .files
        .iter()
        .map(|f| bundle_dir.join(&f.path))
        .collect();
    listed.extend([manifest_path, sig_path]);
    refuse_unlisted(bundle_dir, bundle_dir, &listed)?;
    Ok(manifest)
}

/// Whoever installs a verified bundle may use every file in it.
fn refuse_unlisted(root: &Path, dir: &Path, listed: &BTreeSet<PathBuf>) -> Result<(), BundleError> {
    let io = |source| BundleError::Io {
        path: dir.to_path_buf(),
        source,
    };
    for entry in fs::read_dir(dir).map_err(io)? {
        let entry = entry.map_err(io)?;
        let path = entry.path();
        // A link to a folder is not followed, so it counts as a file that is not listed.
        if entry.file_type().map_err(io)?.is_dir() {
            refuse_unlisted(root, &path, listed)?;
        } else if !listed.contains(&path) {
            let name = path.strip_prefix(root).unwrap_or(&path);
            return Err(BundleError::UnlistedFile(name.display().to_string()));
        }
    }
    Ok(())
}

fn validate_safe_relpath(rel: &str) -> Result<(), BundleError> {
    let path = Path::new(rel);
    if path.is_absolute() {
        return Err(BundleError::UnsafePath(rel.to_string()));
    }
    for comp in path.components() {
        if matches!(
            comp,
            std::path::Component::ParentDir
                | std::path::Component::RootDir
                | std::path::Component::Prefix(_)
        ) {
            return Err(BundleError::UnsafePath(rel.to_string()));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signs_verifies_and_catches_tampering_and_wrong_key() {
        let tmp = tempfile::tempdir().unwrap();
        let artifact = tmp.path().join("firmware.bin");
        fs::write(&artifact, b"fake firmware image v1").unwrap();

        let key = ReleaseSigningKey::generate();
        let pubkey = key.verifying_key();
        let digest = digest_file(&artifact, "firmware.bin", "artifact").unwrap();
        let manifest = ReleaseManifest {
            schema_version: 1,
            product: "sensor-node".into(),
            version: "1.0.0".into(),
            supplier: Some("Ellops".into()),
            hw_rev: Some(1),
            support_until: Some("2029-12-31".into()),
            security_contact: Some("sec@example.com".into()),
            git_commit: Some("deadbeef".into()),
            created_at: "2026-12-20T11:20:00Z".into(),
            signing_pubkey_hex: pubkey.to_hex(),
            tgwpkg: None,
            checks_passed: true,
            files: vec![digest],
        };

        write_signed_bundle(tmp.path(), &manifest, &key).unwrap();
        let verified = verify_bundle(tmp.path(), &pubkey).unwrap();
        assert_eq!(verified.product, "sensor-node");

        let other = ReleaseSigningKey::generate().verifying_key();
        assert!(matches!(
            verify_bundle(tmp.path(), &other),
            Err(BundleError::BadSignature)
        ));

        // A file that nobody signed, in the folder or below it.
        for extra in ["install.sh", "scripts/install.sh"] {
            let path = tmp.path().join(extra);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, "echo").unwrap();
            assert!(matches!(
                verify_bundle(tmp.path(), &pubkey),
                Err(BundleError::UnlistedFile(_))
            ));
            fs::remove_file(path).unwrap();
        }

        // Flip 1 byte in firmware.bin
        let mut bytes = fs::read(&artifact).unwrap();
        bytes[0] ^= 1;
        fs::write(&artifact, bytes).unwrap();
        assert!(matches!(
            verify_bundle(tmp.path(), &pubkey),
            Err(BundleError::HashMismatch { .. })
        ));
    }

    #[test]
    fn rejects_parent_traversal_in_manifest() {
        let tmp = tempfile::tempdir().unwrap();
        let key = ReleaseSigningKey::generate();
        let manifest = ReleaseManifest {
            schema_version: 1,
            product: "evil".into(),
            version: "1.0.0".into(),
            supplier: None,
            hw_rev: None,
            support_until: None,
            security_contact: None,
            git_commit: None,
            created_at: "2026-12-20T11:20:00Z".into(),
            signing_pubkey_hex: key.verifying_key().to_hex(),
            tgwpkg: None,
            checks_passed: true,
            files: vec![FileDigest {
                path: "../secret.txt".into(),
                role: "artifact".into(),
                size_bytes: 0,
                sha256: sha256_hex(b""),
            }],
        };
        write_signed_bundle(tmp.path(), &manifest, &key).unwrap();
        assert!(matches!(
            verify_bundle(tmp.path(), &key.verifying_key()),
            Err(BundleError::UnsafePath(_))
        ));
    }
}
