use std::collections::BTreeMap;

use bytes::Bytes;
use chrono::{SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tv_spec::{
    Blake3Digest, CaseManifest, HexDigest64, KeyDomain, RestoreProof, SafeRelPath, SnapshotId,
};

use crate::cas::{
    DEFAULT_MAX_DECOMPRESSED_BYTES, blake3_of, check_size, domain_for_staged_path, open_raw_object,
    open_sanitized_object,
};
use crate::revision::{RevisionObject, revision_objects};
use crate::store::MAX_CIPHERTEXT_BYTES;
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

fn check_staging(
    manifest: &CaseManifest,
    manifest_bytes: &[u8],
    files: &BTreeMap<SafeRelPath, Bytes>,
) -> Result<BTreeMap<SafeRelPath, Blake3Digest>, VaultError> {
    check_size(manifest_bytes)?;
    for bytes in files.values() {
        check_size(bytes)?;
    }
    let staged: CaseManifest = serde_json::from_slice(manifest_bytes)
        .map_err(|_| VaultError::Backend("invalid staged manifest".into()))?;
    if &staged != manifest || files.keys().ne(manifest.files_blake3().keys()) {
        return Err(VaultError::Backend(
            "staging does not match the manifest".into(),
        ));
    }
    let mut sanitized = BTreeMap::new();
    for ((path, bytes), expected) in files.iter().zip(manifest.files_blake3().values()) {
        let actual = blake3_of(bytes)?;
        if &actual != expected {
            return Err(VaultError::IntegrityMismatch {
                expected: expected.as_str().to_owned(),
                actual: actual.as_str().to_owned(),
            });
        }
        if domain_for_staged_path(path)? == KeyDomain::Sanitized {
            sanitized.insert(path.clone(), actual);
        }
    }
    Ok(sanitized)
}

struct Custody<'a> {
    sanitized: &'a dyn SanitizedKeyRing,
    raw: &'a dyn RawKeyRing,
}

impl Custody<'_> {
    fn open(&self, object: RevisionObject<'_>, ciphertext: &[u8]) -> Result<Bytes, VaultError> {
        match object.domain {
            KeyDomain::Raw => open_raw_object(
                object.digest,
                ciphertext,
                self.raw,
                DEFAULT_MAX_DECOMPRESSED_BYTES,
            ),
            KeyDomain::Sanitized => open_sanitized_object(
                object.digest,
                ciphertext,
                self.sanitized,
                DEFAULT_MAX_DECOMPRESSED_BYTES,
            ),
        }
    }

    fn seal(&self, domain: KeyDomain, plaintext: &[u8]) -> Result<Bytes, VaultError> {
        match domain {
            KeyDomain::Raw => self.raw.encrypt_raw_zstd(plaintext),
            KeyDomain::Sanitized => self.sanitized.encrypt_sanitized_zstd(plaintext),
        }
    }
}

fn verify_sha256(expected: &HexDigest64, plaintext: &[u8]) -> Result<(), VaultError> {
    use std::fmt::Write;
    let mut actual = String::with_capacity(64);
    for byte in Sha256::digest(plaintext) {
        let _ = write!(&mut actual, "{byte:02x}");
    }
    if expected.as_str() != actual {
        return Err(VaultError::IntegrityMismatch {
            expected: expected.as_str().to_owned(),
            actual,
        });
    }
    Ok(())
}

async fn existing_object_is_valid(
    backend: &impl VaultBackend,
    keys: &Custody<'_>,
    object: RevisionObject<'_>,
) -> Result<bool, VaultError> {
    let size = backend.head_object(object.domain, object.digest).await?;
    if !matches!(size, Some(1..=MAX_CIPHERTEXT_BYTES)) {
        return Ok(false);
    }
    let ciphertext = match backend.get_object(object.domain, object.digest).await {
        Err(VaultError::NotFound(_)) => return Ok(false),
        result => result?,
    };
    let Ok(restored) = keys.open(object, &ciphertext) else {
        return Ok(false);
    };
    verify_sha256(object.sha256, &restored)?;
    Ok(true)
}

async fn verify_uploaded_objects(
    backend: &impl VaultBackend,
    keys: &Custody<'_>,
    objects: &[RevisionObject<'_>],
) -> Result<(), VaultError> {
    for &object in objects {
        let bytes = backend.get_object(object.domain, object.digest).await?;
        let restored = keys.open(object, &bytes)?;
        verify_sha256(object.sha256, &restored)?;
    }
    Ok(())
}

async fn publish_and_verify_ref(
    backend: &impl VaultBackend,
    sanitized_keys: &impl SanitizedKeyRing,
    manifest: &CaseManifest,
    manifest_bytes: &[u8],
) -> Result<SnapshotId, VaultError> {
    let manifest_b3 = blake3_of(manifest_bytes)?;
    let snapshot_id = SnapshotId::parse(&manifest_b3.as_str()[..16])?;
    let encrypted_ref = sanitized_keys.encrypt_sanitized(manifest_bytes)?;
    let conflict = match backend
        .put_ref(manifest.case_id(), manifest.revision(), encrypted_ref)
        .await
    {
        Ok(()) => None,
        Err(e @ VaultError::Conflict(_)) => Some(e),
        Err(e) => return Err(e),
    };
    let fetched = backend
        .get_ref(manifest.case_id(), manifest.revision())
        .await?;
    let restored = sanitized_keys.decrypt_sanitized(&fetched)?;
    if restored.as_ref() != manifest_bytes {
        if let Some(e) = conflict {
            return Err(e);
        }
        return Err(VaultError::IntegrityMismatch {
            expected: manifest_b3.as_str().to_owned(),
            actual: blake3_of(&restored)?.as_str().to_owned(),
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
    let mut bytes = serde_json::to_vec_pretty(manifest)
        .map_err(|e| VaultError::Backend(format!("serialize manifest ref: {e}")))?;
    bytes.push(b'\n');
    upload_and_verify_revision_with_manifest_bytes(
        backend,
        sanitized_keys,
        raw_keys,
        manifest,
        &bytes,
        files,
    )
    .await
}

/// Publishes the exact staged encoding after validating it against the supplied manifest.
pub async fn upload_and_verify_revision_with_manifest_bytes<B, S, R>(
    backend: &B,
    sanitized_keys: &S,
    raw_keys: &R,
    manifest: &CaseManifest,
    manifest_bytes: &[u8],
    files: &BTreeMap<SafeRelPath, Bytes>,
) -> Result<(UploadVerifyReport, RestoreProof), VaultError>
where
    B: VaultBackend,
    S: SanitizedKeyRing,
    R: RawKeyRing,
{
    let sanitized_objects = check_staging(manifest, manifest_bytes, files)?;
    let keys = Custody {
        sanitized: sanitized_keys,
        raw: raw_keys,
    };
    let mut uploaded = Vec::new();
    for object in revision_objects(manifest)? {
        if existing_object_is_valid(backend, &keys, object).await? {
            continue;
        }
        let plaintext = files
            .get(object.path)
            .ok_or_else(|| VaultError::Backend("missing staged file".into()))?;
        let ciphertext = keys.seal(object.domain, plaintext)?;
        backend
            .put_object(object.domain, object.digest, ciphertext)
            .await?;
        uploaded.push(object);
    }

    verify_uploaded_objects(backend, &keys, &uploaded).await?;
    let snapshot_id =
        publish_and_verify_ref(backend, sanitized_keys, manifest, manifest_bytes).await?;
    let uploaded_objects = uploaded.len();
    let verified_objects = files.len();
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
        deduplicated_objects: files.len() - uploaded_objects,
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
    let objects = revision_objects(manifest)?;
    let keys = Custody {
        sanitized: sanitized_keys,
        raw: raw_keys,
    };
    verify_uploaded_objects(backend, &keys, &objects).await?;
    Ok(manifest.files_blake3().len())
}
