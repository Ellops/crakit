//! Reads `TGWPKG01` OTA firmware packages, the format of `tgw-ota-cli` and `tgw-studio`
//! (`TGWPKG01 || 137-byte TGW2 OtaOffer frame || app image`).
//!
//! The manifest of a release then records the firmware version and the hardware revision,
//! and a package whose image is not the offered one is never signed.

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::bundle::sha256_hex;

/// 8-byte magic header used by `tgw-ota-cli sign --out` and `tgw-studio`.
pub const TGWPKG_MAGIC: [u8; 8] = *b"TGWPKG01";
const HEADER_LEN: usize = 23;
const OTA_OFFER_PAYLOAD_LEN: usize = 112;
const CRC_LEN: usize = 2;
const OTA_OFFER_FRAME_LEN: usize = HEADER_LEN + OTA_OFFER_PAYLOAD_LEN + CRC_LEN;
const MSG_TYPE_OTA_OFFER: u8 = 0x07;
const OTA_FLAG_REQUIRE_CONFIRM: u32 = 0x01;

/// Why a file that starts with the `TGWPKG01` magic cannot be shipped.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TgwPkgError {
    /// The header is cut off or is not an OTA offer.
    #[error("the OTA package has no valid offer header")]
    Header,
    /// The checksum of the header does not match.
    #[error("the header of the OTA package is damaged (CRC mismatch)")]
    Crc,
    /// The image is shorter or longer than the offer says.
    #[error("the OTA offer is for {offered} bytes, but the image has {actual}")]
    Size {
        /// Size in the offer.
        offered: u32,
        /// Size in the file.
        actual: usize,
    },
    /// The image is not the one that was offered. A node would reject it.
    #[error("the OTA offer is for image {offered}, but the package has image {actual}")]
    Hash {
        /// SHA-256 in the offer.
        offered: String,
        /// SHA-256 of the image.
        actual: String,
    },
}

/// The offer of a `TGWPKG01` package.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TgwPkgMetadata {
    /// Firmware version code. Nodes refuse a lower one.
    pub version_code: u32,
    /// Hardware revision the image is for.
    pub hw_rev: u16,
    /// OTA transfer chunk size.
    pub chunk_size: u16,
    /// Whether the node must confirm a trial boot.
    pub requires_confirm: bool,
    /// Size of the image in bytes.
    pub image_size: u32,
    /// SHA-256 of the image.
    pub image_sha256: String,
}

/// Reads the offer of an OTA package and checks that it fits the image.
///
/// The Ed25519 signature inside the offer is not checked: the node does that with its own
/// key.
///
/// # Errors
/// Returns [`TgwPkgError`] for a damaged package. Any other file gives `Ok(None)`.
pub fn inspect_tgwpkg(bytes: &[u8]) -> Result<Option<TgwPkgMetadata>, TgwPkgError> {
    let Some(rest) = bytes.strip_prefix(&TGWPKG_MAGIC) else {
        return Ok(None);
    };
    let (frame, image) = rest
        .split_at_checked(OTA_OFFER_FRAME_LEN)
        .ok_or(TgwPkgError::Header)?;
    let (body, crc) = frame.split_at(OTA_OFFER_FRAME_LEN - CRC_LEN);
    let payload_len = u16::from_be_bytes([body[21], body[22]]);
    if body[..4] != [b'T', b'G', 0x01, MSG_TYPE_OTA_OFFER]
        || usize::from(payload_len) != OTA_OFFER_PAYLOAD_LEN
    {
        return Err(TgwPkgError::Header);
    }
    if crc != crc16_ccitt(&body[2..]).to_be_bytes() {
        return Err(TgwPkgError::Crc);
    }

    let p = &body[HEADER_LEN..];
    let image_size = u32::from_be_bytes([p[4], p[5], p[6], p[7]]);
    if usize::try_from(image_size) != Ok(image.len()) {
        return Err(TgwPkgError::Size {
            offered: image_size,
            actual: image.len(),
        });
    }
    let image_sha256 = hex::encode(&p[16..48]);
    let actual = sha256_hex(image);
    if image_sha256 != actual {
        return Err(TgwPkgError::Hash {
            offered: image_sha256,
            actual,
        });
    }
    let flags = u32::from_be_bytes([p[12], p[13], p[14], p[15]]);
    Ok(Some(TgwPkgMetadata {
        version_code: u32::from_be_bytes([p[0], p[1], p[2], p[3]]),
        hw_rev: u16::from_be_bytes([p[10], p[11]]),
        chunk_size: u16::from_be_bytes([p[8], p[9]]),
        requires_confirm: (flags & OTA_FLAG_REQUIRE_CONFIRM) != 0,
        image_size,
        image_sha256,
    }))
}

fn crc16_ccitt(data: &[u8]) -> u16 {
    let mut crc: u16 = 0xFFFF;
    for &b in data {
        crc ^= u16::from(b) << 8;
        for _ in 0..8 {
            if (crc & 0x8000) != 0 {
                crc = (crc << 1) ^ 0x1021;
            } else {
                crc <<= 1;
            }
        }
    }
    crc
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    fn package(image: &[u8]) -> Vec<u8> {
        let mut body = vec![0u8; OTA_OFFER_FRAME_LEN - CRC_LEN];
        body[..4].copy_from_slice(&[b'T', b'G', 0x01, MSG_TYPE_OTA_OFFER]);
        body[21..23].copy_from_slice(&112u16.to_be_bytes());
        let p = &mut body[HEADER_LEN..];
        p[0..4].copy_from_slice(&4u32.to_be_bytes());
        p[4..8].copy_from_slice(&u32::try_from(image.len()).unwrap().to_be_bytes());
        p[8..10].copy_from_slice(&256u16.to_be_bytes());
        p[10..12].copy_from_slice(&2u16.to_be_bytes());
        p[12..16].copy_from_slice(&OTA_FLAG_REQUIRE_CONFIRM.to_be_bytes());
        p[16..48].copy_from_slice(&Sha256::digest(image));
        let crc = crc16_ccitt(&body[2..]).to_be_bytes();
        [&TGWPKG_MAGIC[..], &body, &crc, image].concat()
    }

    #[test]
    fn reads_the_offer_and_ignores_other_files() {
        assert_eq!(inspect_tgwpkg(b"\x7fELF plain binary"), Ok(None));
        let offer = inspect_tgwpkg(&package(b"image")).unwrap().unwrap();
        assert_eq!((offer.version_code, offer.hw_rev), (4, 2));
        assert_eq!((offer.chunk_size, offer.image_size), (256, 5));
        assert!(offer.requires_confirm);
    }

    #[test]
    fn every_kind_of_damage_is_an_error() {
        let good = package(b"image");
        let last = good.len() - 1;
        let mut header = good.clone();
        header[40] ^= 1;
        assert_eq!(inspect_tgwpkg(&header), Err(TgwPkgError::Crc));
        let mut image = good.clone();
        image[last] ^= 1;
        assert!(matches!(
            inspect_tgwpkg(&image),
            Err(TgwPkgError::Hash { .. })
        ));
        assert!(matches!(
            inspect_tgwpkg(&good[..last]),
            Err(TgwPkgError::Size { .. })
        ));
        for len in TGWPKG_MAGIC.len()..TGWPKG_MAGIC.len() + OTA_OFFER_FRAME_LEN {
            assert_eq!(inspect_tgwpkg(&good[..len]), Err(TgwPkgError::Header));
        }
    }
}
