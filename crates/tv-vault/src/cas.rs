use std::io::{Read, Write};

use bytes::Bytes;
use tv_spec::{Blake3Digest, CaseId, KeyDomain, RevisionNumber, SafeRelPath};

use crate::{SanitizedKeyRing, VaultError};

#[cfg(feature = "raw-custody")]
mod custody;
#[cfg(feature = "raw-custody")]
pub use custody::*;

pub const DEFAULT_MAX_DECOMPRESSED_BYTES: u64 = 128 * 1024 * 1024;
const ZSTD_LEVEL: i32 = 3;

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

pub(crate) fn check_size(plaintext: &[u8]) -> Result<(), VaultError> {
    if plaintext.len() as u64 > DEFAULT_MAX_DECOMPRESSED_BYTES {
        return Err(VaultError::Crypto(
            "plaintext exceeds 128 MiB restore limit".into(),
        ));
    }
    Ok(())
}

pub(crate) fn compress_into(writer: &mut dyn Write, plaintext: &[u8]) -> Result<(), VaultError> {
    let mut encoder = zstd::stream::write::Encoder::new(writer, ZSTD_LEVEL)
        .map_err(|e| VaultError::Crypto(format!("init zstd encoder: {e}")))?;
    encoder
        .write_all(plaintext)
        .map_err(|e| VaultError::Crypto(format!("write zstd stream: {e}")))?;
    encoder
        .finish()
        .map_err(|e| VaultError::Crypto(format!("finish zstd stream: {e}")))?;
    Ok(())
}

pub(crate) fn decompress_bounded(reader: impl Read, max_bytes: u64) -> Result<Bytes, VaultError> {
    let mut decoder = zstd::stream::read::Decoder::new(reader)
        .map_err(|e| VaultError::Crypto(format!("init zstd decoder: {e}")))?;
    decoder
        .window_log_max(DEFAULT_MAX_DECOMPRESSED_BYTES.ilog2())
        .map_err(|e| VaultError::Crypto(format!("limit zstd window: {e}")))?;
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

fn checked_plaintext(expected: &Blake3Digest, plaintext: Bytes) -> Result<Bytes, VaultError> {
    let actual = blake3_of(&plaintext)?;
    if &actual != expected {
        return Err(VaultError::IntegrityMismatch {
            expected: expected.as_str().to_owned(),
            actual: actual.as_str().to_owned(),
        });
    }
    Ok(plaintext)
}

pub fn seal_sanitized_object(
    plaintext: &[u8],
    keys: &dyn SanitizedKeyRing,
) -> Result<(Blake3Digest, Bytes), VaultError> {
    check_size(plaintext)?;
    Ok((
        blake3_of(plaintext)?,
        keys.encrypt_sanitized_zstd(plaintext)?,
    ))
}

pub fn open_sanitized_object(
    expected_digest: &Blake3Digest,
    ciphertext: &[u8],
    keys: &dyn SanitizedKeyRing,
    max_decompressed_bytes: u64,
) -> Result<Bytes, VaultError> {
    checked_plaintext(
        expected_digest,
        keys.decrypt_sanitized_zstd(ciphertext, max_decompressed_bytes)?,
    )
}
