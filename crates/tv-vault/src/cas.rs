use std::collections::BTreeMap;
use std::io::{Cursor, Read};

use bytes::Bytes;
use serde::{Deserialize, Serialize};
use tv_spec::{Blake3Digest, CaseId, KeyDomain, RevisionNumber, SafeRelPath};

use crate::{SanitizedKeyRing, VaultError};

#[cfg(feature = "raw-custody")]
use crate::RawKeyRing;

pub const DEFAULT_MAX_DECOMPRESSED_BYTES: u64 = 128 * 1024 * 1024;
const ZSTD_LEVEL: i32 = 3;
const TVPACK_FORMAT: &str = "tvpack-v1";

#[must_use]
pub fn domain_dir(domain: KeyDomain) -> &'static str {
    match domain {
        KeyDomain::Raw => "raw",
        KeyDomain::Sanitized => "sanitized",
    }
}

#[must_use]
pub fn object_rel_path(domain: KeyDomain, digest: &Blake3Digest) -> String {
    format!(
        "objects/{}/{}/{}.zst.age",
        domain_dir(domain),
        digest.prefix2(),
        digest.as_str()
    )
}

#[must_use]
pub fn ref_rel_path(case_id: &CaseId, revision: RevisionNumber) -> String {
    format!("refs/{}/rev-{}.json.age", case_id.as_str(), revision.get())
}

#[must_use]
pub fn proof_rel_path(case_id: &CaseId, revision: RevisionNumber) -> String {
    format!(
        "proofs/{}/rev-{}.proof.json",
        case_id.as_str(),
        revision.get()
    )
}

#[must_use]
pub fn pack_rel_path(domain: KeyDomain, case_id: &CaseId, revision: RevisionNumber) -> String {
    format!(
        "packs/{}/{}_rev-{}.tvpack.zst.age",
        domain_dir(domain),
        case_id.as_str(),
        revision.get()
    )
}

pub fn domain_for_staged_path(rel: &SafeRelPath) -> Result<KeyDomain, VaultError> {
    if rel.is_agent_readable_layer() {
        Ok(KeyDomain::Sanitized)
    } else if rel.as_str().starts_with("raw/") {
        Ok(KeyDomain::Raw)
    } else {
        Err(VaultError::KeyDomainViolation(
            "staged path must be under raw/, sanitized/, or distilled/",
        ))
    }
}

pub fn blake3_of(bytes: &[u8]) -> Result<Blake3Digest, VaultError> {
    Ok(Blake3Digest::parse(
        blake3::hash(bytes).to_hex().to_string(),
    )?)
}

fn compress_zstd(plaintext: &[u8]) -> Result<Vec<u8>, VaultError> {
    zstd::encode_all(Cursor::new(plaintext), ZSTD_LEVEL)
        .map_err(|e| VaultError::Crypto(format!("zstd compress failed: {e}")))
}

fn decompress_zstd_bounded(compressed: &[u8], max_bytes: u64) -> Result<Bytes, VaultError> {
    let decoder = zstd::stream::read::Decoder::new(Cursor::new(compressed))
        .map_err(|e| VaultError::Crypto(format!("zstd decode init failed: {e}")))?;
    let mut out = Vec::new();
    decoder
        .take(max_bytes.saturating_add(1))
        .read_to_end(&mut out)
        .map_err(|e| VaultError::Crypto(format!("zstd decode failed: {e}")))?;
    if (out.len() as u64) > max_bytes {
        return Err(VaultError::Crypto(format!(
            "zstd decompressed payload exceeded {max_bytes} byte cap"
        )));
    }
    Ok(Bytes::from(out))
}

pub fn seal_sanitized_object(
    plaintext: &[u8],
    keys: &dyn SanitizedKeyRing,
) -> Result<(Blake3Digest, Bytes), VaultError> {
    let digest = blake3_of(plaintext)?;
    let compressed = compress_zstd(plaintext)?;
    let ciphertext = keys.encrypt_sanitized(&compressed)?;
    Ok((digest, ciphertext))
}

pub fn open_sanitized_object(
    expected_digest: &Blake3Digest,
    ciphertext: &[u8],
    keys: &dyn SanitizedKeyRing,
    max_decompressed_bytes: u64,
) -> Result<Bytes, VaultError> {
    let compressed = keys.decrypt_sanitized(ciphertext)?;
    let plaintext = decompress_zstd_bounded(&compressed, max_decompressed_bytes)?;
    let actual = blake3_of(&plaintext)?;
    if &actual != expected_digest {
        return Err(VaultError::IntegrityMismatch {
            expected: expected_digest.as_str().to_owned(),
            actual: actual.as_str().to_owned(),
        });
    }
    Ok(plaintext)
}

#[cfg(feature = "raw-custody")]
pub fn seal_raw_object(
    plaintext: &[u8],
    keys: &dyn RawKeyRing,
) -> Result<(Blake3Digest, Bytes), VaultError> {
    let digest = blake3_of(plaintext)?;
    let compressed = compress_zstd(plaintext)?;
    let ciphertext = keys.encrypt_raw(&compressed)?;
    Ok((digest, ciphertext))
}

#[cfg(feature = "raw-custody")]
pub fn open_raw_object(
    expected_digest: &Blake3Digest,
    ciphertext: &[u8],
    keys: &dyn RawKeyRing,
    max_decompressed_bytes: u64,
) -> Result<Bytes, VaultError> {
    let compressed = keys.decrypt_raw(ciphertext)?;
    let plaintext = decompress_zstd_bounded(&compressed, max_decompressed_bytes)?;
    let actual = blake3_of(&plaintext)?;
    if &actual != expected_digest {
        return Err(VaultError::IntegrityMismatch {
            expected: expected_digest.as_str().to_owned(),
            actual: actual.as_str().to_owned(),
        });
    }
    Ok(plaintext)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PackedBundle {
    format: String,
    objects: BTreeMap<String, Vec<u8>>,
}

pub fn seal_sanitized_pack(
    entries: &BTreeMap<Blake3Digest, Bytes>,
    keys: &dyn SanitizedKeyRing,
) -> Result<Bytes, VaultError> {
    let objects = entries
        .iter()
        .map(|(k, v)| (k.as_str().to_owned(), v.to_vec()))
        .collect();
    let bundle = PackedBundle {
        format: TVPACK_FORMAT.to_owned(),
        objects,
    };
    let encoded = serde_json::to_vec(&bundle)
        .map_err(|e| VaultError::Crypto(format!("serialize tvpack failed: {e}")))?;
    let compressed = compress_zstd(&encoded)?;
    keys.encrypt_sanitized(&compressed)
}

pub fn open_sanitized_pack(
    ciphertext: &[u8],
    keys: &dyn SanitizedKeyRing,
    max_decompressed_bytes: u64,
) -> Result<BTreeMap<Blake3Digest, Bytes>, VaultError> {
    let compressed = keys.decrypt_sanitized(ciphertext)?;
    let encoded = decompress_zstd_bounded(&compressed, max_decompressed_bytes)?;
    let bundle: PackedBundle = serde_json::from_slice(&encoded)
        .map_err(|e| VaultError::Crypto(format!("parse tvpack failed: {e}")))?;
    if bundle.format != TVPACK_FORMAT {
        return Err(VaultError::Crypto(format!(
            "unsupported tvpack format: {}",
            bundle.format
        )));
    }
    let mut verified = BTreeMap::new();
    for (digest_str, raw) in bundle.objects {
        let expected = Blake3Digest::parse(digest_str)?;
        let actual = blake3_of(&raw)?;
        if actual != expected {
            return Err(VaultError::IntegrityMismatch {
                expected: expected.as_str().to_owned(),
                actual: actual.as_str().to_owned(),
            });
        }
        verified.insert(expected, Bytes::from(raw));
    }
    Ok(verified)
}
