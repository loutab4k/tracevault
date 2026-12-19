use std::collections::BTreeMap;

use bytes::Bytes;
use chrono::{SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tv_spec::{
    Blake3Digest, CaseManifest, HexDigest64, KeyDomain, RestoreProof, SafeRelPath, SnapshotId,
};

use crate::cas::{
    DEFAULT_MAX_DECOMPRESSED_BYTES, blake3_of, domain_for_staged_path, open_raw_object,
    open_sanitized_object, seal_raw_object, seal_sanitized_object,
};
use crate::{RawKeyRing, SanitizedKeyRing, VaultBackend, VaultError};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UploadVerifyReport {
    pub case_id: String,
    pub revision: u32,
    pub snapshot_id: String,
    pub uploaded_objects: usize,
    pub deduplicated_objects: usize,
    pub verified_objects: usize,
    pub sanitized_objects: BTreeMap<SafeRelPath, Blake3Digest>,
}

fn sha256_hex(bytes: &[u8]) -> Result<HexDigest64, VaultError> {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    Ok(HexDigest64::parse("sha256", out)?)
}

fn ensure_complete_file_set(
    manifest: &CaseManifest,
    files: &BTreeMap<SafeRelPath, Bytes>,
) -> Result<(), VaultError> {
    if manifest.files_blake3().is_empty() {
        return Err(VaultError::Backend(
            "refusing to upload manifest with empty files_blake3".to_owned(),
        ));
    }
    if manifest.files_blake3().len() != manifest.files_sha256().len()
        || !manifest
            .files_blake3()
            .keys()
            .all(|k| manifest.files_sha256().contains_key(k))
    {
        return Err(VaultError::Backend(
            "manifest files_blake3 and files_sha256 key sets do not match".to_owned(),
        ));
    }
    if manifest.files_blake3().len() != files.len()
        || !manifest
            .files_blake3()
            .keys()
            .all(|k| files.contains_key(k))
    {
        return Err(VaultError::Backend(
            "staged files set does not match manifest files_blake3 keys".to_owned(),
        ));
    }
    Ok(())
}

async fn verify_uploaded_objects<B, S, R>(
    backend: &B,
    sanitized_keys: &S,
    raw_keys: &R,
    manifest: &CaseManifest,
    domain_digests: &[(SafeRelPath, KeyDomain, Blake3Digest)],
) -> Result<usize, VaultError>
where
    B: VaultBackend,
    S: SanitizedKeyRing,
    R: RawKeyRing,
{
    let mut verified_objects = 0usize;
    for (rel, domain, digest) in domain_digests {
        let fetched = backend.get_object(*domain, digest).await?;
        let restored = match domain {
            KeyDomain::Raw => {
                open_raw_object(digest, &fetched, raw_keys, DEFAULT_MAX_DECOMPRESSED_BYTES)?
            }
            KeyDomain::Sanitized => open_sanitized_object(
                digest,
                &fetched,
                sanitized_keys,
                DEFAULT_MAX_DECOMPRESSED_BYTES,
            )?,
        };
        let actual_sha = sha256_hex(&restored)?;
        if let Some(expected_sha) = manifest.files_sha256().get(rel)
            && expected_sha != &actual_sha
        {
            return Err(VaultError::IntegrityMismatch {
                expected: expected_sha.as_str().to_owned(),
                actual: actual_sha.as_str().to_owned(),
            });
        }
        verified_objects += 1;
    }
    Ok(verified_objects)
}

async fn existing_object_is_valid<B, S, R>(
    backend: &B,
    sanitized_keys: &S,
    raw_keys: &R,
    domain: KeyDomain,
    expected_b3: &Blake3Digest,
) -> Result<bool, VaultError>
where
    B: VaultBackend,
    S: SanitizedKeyRing,
    R: RawKeyRing,
{
    if backend.head_object(domain, expected_b3).await?.is_none() {
        return Ok(false);
    }
    let Ok(ct) = backend.get_object(domain, expected_b3).await else {
        return Ok(false);
    };
    let ok = match domain {
        KeyDomain::Raw => {
            open_raw_object(expected_b3, &ct, raw_keys, DEFAULT_MAX_DECOMPRESSED_BYTES).is_ok()
        }
        KeyDomain::Sanitized => open_sanitized_object(
            expected_b3,
            &ct,
            sanitized_keys,
            DEFAULT_MAX_DECOMPRESSED_BYTES,
        )
        .is_ok(),
    };
    Ok(ok)
}

async fn publish_and_verify_ref<B, S>(
    backend: &B,
    sanitized_keys: &S,
    manifest: &CaseManifest,
) -> Result<SnapshotId, VaultError>
where
    B: VaultBackend,
    S: SanitizedKeyRing,
{
    let mut manifest_text = serde_json::to_string_pretty(manifest)
        .map_err(|e| VaultError::Backend(format!("serialize manifest ref: {e}")))?;
    manifest_text.push('\n');
    let manifest_bytes = manifest_text.into_bytes();
    let manifest_b3 = blake3_of(&manifest_bytes)?;
    let snapshot_id = SnapshotId::parse(&manifest_b3.as_str()[..16])?;
    let encrypted_ref = sanitized_keys.encrypt_sanitized(&manifest_bytes)?;
    backend
        .put_ref(manifest.case_id(), manifest.revision(), encrypted_ref)
        .await?;

    let fetched_ref_ct = backend
        .get_ref(manifest.case_id(), manifest.revision())
        .await?;
    let restored_ref = sanitized_keys.decrypt_sanitized(&fetched_ref_ct)?;
    if restored_ref.as_ref() != manifest_bytes.as_slice() {
        return Err(VaultError::IntegrityMismatch {
            expected: manifest_b3.as_str().to_owned(),
            actual: blake3_of(&restored_ref)?.as_str().to_owned(),
        });
    }
    Ok(snapshot_id)
}

pub async fn upload_and_verify_revision<B, S, R>(
    backend: &B,
    sanitized_keys: &S,
    raw_keys: &R,
    manifest: &CaseManifest,
    files: &BTreeMap<SafeRelPath, Bytes>,
) -> Result<(UploadVerifyReport, RestoreProof), VaultError>
where
    B: VaultBackend,
    S: SanitizedKeyRing,
    R: RawKeyRing,
{
    ensure_complete_file_set(manifest, files)?;

    let mut uploaded_objects = 0usize;
    let mut deduplicated_objects = 0usize;
    let mut sanitized_objects: BTreeMap<SafeRelPath, Blake3Digest> = BTreeMap::new();
    let mut domain_digests: Vec<(SafeRelPath, KeyDomain, Blake3Digest)> =
        Vec::with_capacity(files.len());

    for (rel, plaintext) in files {
        let domain = domain_for_staged_path(rel)?;
        let expected_b3 = blake3_of(plaintext)?;
        if let Some(manifest_b3) = manifest.files_blake3().get(rel)
            && manifest_b3 != &expected_b3
        {
            return Err(VaultError::IntegrityMismatch {
                expected: manifest_b3.as_str().to_owned(),
                actual: expected_b3.as_str().to_owned(),
            });
        }

        if existing_object_is_valid(backend, sanitized_keys, raw_keys, domain, &expected_b3).await?
        {
            deduplicated_objects += 1;
        } else {
            let (digest, ciphertext) = match domain {
                KeyDomain::Raw => seal_raw_object(plaintext, raw_keys)?,
                KeyDomain::Sanitized => seal_sanitized_object(plaintext, sanitized_keys)?,
            };
            backend.put_object(domain, &digest, ciphertext).await?;
            uploaded_objects += 1;
        }

        if domain == KeyDomain::Sanitized {
            sanitized_objects.insert(rel.clone(), expected_b3.clone());
        }
        domain_digests.push((rel.clone(), domain, expected_b3));
    }

    let snapshot_id = publish_and_verify_ref(backend, sanitized_keys, manifest).await?;
    let verified_objects =
        verify_uploaded_objects(backend, sanitized_keys, raw_keys, manifest, &domain_digests)
            .await?;

    let verified_at = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);
    let proof = RestoreProof::new(
        manifest.case_id().clone(),
        manifest.revision(),
        snapshot_id.clone(),
        verified_objects,
    )?;
    let proof_payload = serde_json::json!({
        "case_id": manifest.case_id().as_str(),
        "revision": manifest.revision().get(),
        "snapshot_id": snapshot_id.as_str(),
        "verified_files": verified_objects,
        "verified_at": verified_at,
    });
    let proof_json = serde_json::to_vec_pretty(&proof_payload)
        .map_err(|e| VaultError::Backend(format!("serialize proof: {e}")))?;
    backend
        .put_proof(
            manifest.case_id(),
            manifest.revision(),
            Bytes::from(proof_json),
        )
        .await?;

    let report = UploadVerifyReport {
        case_id: manifest.case_id().as_str().to_owned(),
        revision: manifest.revision().get(),
        snapshot_id: snapshot_id.as_str().to_owned(),
        uploaded_objects,
        deduplicated_objects,
        verified_objects,
        sanitized_objects,
    };
    Ok((report, proof))
}

pub async fn scrub_revision<B, S, R>(
    backend: &B,
    sanitized_keys: &S,
    raw_keys: &R,
    manifest: &CaseManifest,
) -> Result<usize, VaultError>
where
    B: VaultBackend,
    S: SanitizedKeyRing,
    R: RawKeyRing,
{
    if manifest.files_blake3().is_empty()
        || manifest.files_blake3().len() != manifest.files_sha256().len()
        || !manifest
            .files_blake3()
            .keys()
            .all(|k| manifest.files_sha256().contains_key(k))
    {
        return Err(VaultError::Backend(
            "refusing to scrub manifest with empty or mismatched file digest sets".to_owned(),
        ));
    }
    let mut verified = 0usize;
    for (rel, digest) in manifest.files_blake3() {
        let domain = domain_for_staged_path(rel)?;
        let fetched = backend.get_object(domain, digest).await?;
        let restored = match domain {
            KeyDomain::Raw => {
                open_raw_object(digest, &fetched, raw_keys, DEFAULT_MAX_DECOMPRESSED_BYTES)?
            }
            KeyDomain::Sanitized => open_sanitized_object(
                digest,
                &fetched,
                sanitized_keys,
                DEFAULT_MAX_DECOMPRESSED_BYTES,
            )?,
        };
        let actual_sha = sha256_hex(&restored)?;
        if let Some(expected_sha) = manifest.files_sha256().get(rel)
            && expected_sha != &actual_sha
        {
            return Err(VaultError::IntegrityMismatch {
                expected: expected_sha.as_str().to_owned(),
                actual: actual_sha.as_str().to_owned(),
            });
        }
        verified += 1;
    }
    Ok(verified)
}
