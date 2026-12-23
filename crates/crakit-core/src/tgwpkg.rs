//! Optional inspector for `TGWPKG01` signed OTA firmware packages
//! (`TGWPKG01 || 137-byte TGW2 OtaOffer frame || app image`).
//!
//! Kept standalone so `crakit` never depends on `tgw2-proto` while still surfacing embedded
//! firmware version, hardware revision and digest metadata inside release attestations.

use serde::{Deserialize, Serialize};

/// 8-byte magic header used by `tgw-ota-cli sign --out` and `tgw-studio`.
pub const TGWPKG_MAGIC: [u8; 8] = *b"TGWPKG01";
const HEADER_LEN: usize = 23;
const OTA_OFFER_PAYLOAD_LEN: usize = 112;
const CRC_LEN: usize = 2;
const OTA_OFFER_FRAME_LEN: usize = HEADER_LEN + OTA_OFFER_PAYLOAD_LEN + CRC_LEN;
const MSG_TYPE_OTA_OFFER: u8 = 0x07;
const OTA_FLAG_REQUIRE_CONFIRM: u32 = 0x01;
const IMAGE_START: usize = TGWPKG_MAGIC.len() + OTA_OFFER_FRAME_LEN;

/// Parsed metadata extracted from a `TGWPKG01` container header.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TgwPkgMetadata {
    /// Anti-rollback monotonic firmware version code.
    pub version_code: u32,
    /// Declared image payload size in bytes.
    pub image_size: u32,
    /// Actual trailing image byte count in the file.
    pub actual_image_size: usize,
    /// Hardware revision code.
    pub hw_rev: u16,
    /// OTA transfer chunk size.
    pub chunk_size: u16,
    /// Whether the node must confirm a trial boot.
    pub requires_confirm: bool,
    /// SHA-256 hex digest recorded in the offer header.
    pub offer_image_sha256: String,
    /// Whether the embedded TGW2 frame CRC-16/CCITT-FALSE matched.
    pub frame_crc_ok: bool,
}

/// Inspects `bytes` for a `TGWPKG01` header. Returns `None` for non-TGW binaries.
#[must_use]
pub fn inspect_tgwpkg(bytes: &[u8]) -> Option<TgwPkgMetadata> {
    if bytes.len() < IMAGE_START || bytes[..8] != TGWPKG_MAGIC {
        return None;
    }
    let frame = &bytes[8..IMAGE_START];
    if &frame[0..2] != b"TG" || frame[2] != 0x01 || frame[3] != MSG_TYPE_OTA_OFFER {
        return None;
    }
    let payload_len = usize::from(u16::from_be_bytes([frame[21], frame[22]]));
    if payload_len != OTA_OFFER_PAYLOAD_LEN {
        return None;
    }
    let stored_crc = u16::from_be_bytes([
        frame[HEADER_LEN + payload_len],
        frame[HEADER_LEN + payload_len + 1],
    ]);
    let computed_crc = crc16_ccitt(&frame[2..HEADER_LEN + payload_len]);

    let p = &frame[HEADER_LEN..HEADER_LEN + OTA_OFFER_PAYLOAD_LEN];
    let version_code = u32::from_be_bytes([p[0], p[1], p[2], p[3]]);
    let image_size = u32::from_be_bytes([p[4], p[5], p[6], p[7]]);
    let chunk_size = u16::from_be_bytes([p[8], p[9]]);
    let hw_rev = u16::from_be_bytes([p[10], p[11]]);
    let flags = u32::from_be_bytes([p[12], p[13], p[14], p[15]]);
    let offer_image_sha256 = hex::encode(&p[16..48]);

    Some(TgwPkgMetadata {
        version_code,
        image_size,
        actual_image_size: bytes.len() - IMAGE_START,
        hw_rev,
        chunk_size,
        requires_confirm: (flags & OTA_FLAG_REQUIRE_CONFIRM) != 0,
        offer_image_sha256,
        frame_crc_ok: stored_crc == computed_crc,
    })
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

    fn synthetic_tgwpkg(version: u32, hw_rev: u16, image: &[u8]) -> Vec<u8> {
        let mut frame = vec![0u8; OTA_OFFER_FRAME_LEN];
        frame[0..2].copy_from_slice(b"TG");
        frame[2] = 0x01;
        frame[3] = MSG_TYPE_OTA_OFFER;
        frame[21..23]
            .copy_from_slice(&(u16::try_from(OTA_OFFER_PAYLOAD_LEN).unwrap()).to_be_bytes());
        let p = &mut frame[HEADER_LEN..HEADER_LEN + OTA_OFFER_PAYLOAD_LEN];
        p[0..4].copy_from_slice(&version.to_be_bytes());
        p[4..8].copy_from_slice(&(u32::try_from(image.len()).unwrap()).to_be_bytes());
        p[8..10].copy_from_slice(&256u16.to_be_bytes());
        p[10..12].copy_from_slice(&hw_rev.to_be_bytes());
        p[12..16].copy_from_slice(&OTA_FLAG_REQUIRE_CONFIRM.to_be_bytes());
        p[16..48].copy_from_slice(&[0xAB; 32]);
        let crc = crc16_ccitt(&frame[2..HEADER_LEN + OTA_OFFER_PAYLOAD_LEN]);
        frame[HEADER_LEN + OTA_OFFER_PAYLOAD_LEN..].copy_from_slice(&crc.to_be_bytes());
        [&TGWPKG_MAGIC[..], &frame, image].concat()
    }

    #[test]
    fn extracts_valid_tgwpkg_header_and_ignores_plain_binaries() {
        assert!(inspect_tgwpkg(b"ELF\x7fplain binary").is_none());
        let pkg = synthetic_tgwpkg(4, 2, &[1, 2, 3, 4]);
        let meta = inspect_tgwpkg(&pkg).unwrap();
        assert_eq!(meta.version_code, 4);
        assert_eq!(meta.hw_rev, 2);
        assert_eq!(meta.image_size, 4);
        assert_eq!(meta.actual_image_size, 4);
        assert!(meta.requires_confirm);
        assert!(meta.frame_crc_ok);
    }
}
