use serde::{Deserialize, Serialize};
use tv_spec::{CaseId, CaseManifest, RevisionNumber, SecondaryReplicationProof};

use crate::revision::{RevisionObject, revision_objects};
use crate::store::MAX_CIPHERTEXT_BYTES;
use crate::{SanitizedKeyRing, VaultBackend, VaultError, VaultMeta};

/// Counts manifest paths. Aliases of the same domain and digest share one verified copy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplicationReport {
    pub case_id: String,
    pub revision: u32,
    pub primary_backend_id: String,
    pub secondary_backend_id: String,
    pub replicated_objects: usize,
    pub deduplicated_objects: usize,
    pub verified_objects: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplicationOutcome {
    pub report: ReplicationReport,
    pub proof: SecondaryReplicationProof,
}

fn check_separation<P, S>(primary: &P, secondary: &S, secondary_id: &str) -> Result<(), VaultError>
where
    P: VaultBackend + ?Sized,
    S: VaultBackend + ?Sized,
{
    let primary_id = primary.backend_id().trim();
    if primary_id.is_empty()
        || secondary_id.is_empty()
        || primary_id == secondary_id
        || std::ptr::addr_eq(std::ptr::from_ref(primary), std::ptr::from_ref(secondary))
    {
        return Err(VaultError::Conflict(
            "replication requires two distinct backends".into(),
        ));
    }
    if let (Some(a), Some(b)) = (
        primary.storage_fingerprint(),
        secondary.storage_fingerprint(),
    ) && a == b
    {
        return Err(VaultError::Conflict(
            "replication endpoints coincide".into(),
        ));
    }
    if let (Some(a), Some(b)) = (primary.local_root(), secondary.local_root()) {
        let a = a.canonicalize()?;
        let b = b.canonicalize()?;
        if a.starts_with(&b) || b.starts_with(&a) {
            return Err(VaultError::Conflict("vault directories overlap".into()));
        }
    }
    Ok(())
}

async fn ensure_meta<S: VaultBackend + ?Sized>(
    secondary: &S,
    expected: &VaultMeta,
) -> Result<(), VaultError> {
    let stored = match secondary.get_vault_meta().await {
        Err(VaultError::NotFound(_)) => {
            match secondary.initialize_vault_meta(expected).await {
                Ok(()) | Err(VaultError::Conflict(_)) => {}
                Err(e) => return Err(e),
            }
            secondary.get_vault_meta().await?
        }
        result => result?,
    };
    if stored != *expected {
        return Err(VaultError::Conflict(
            "secondary vault metadata differs".into(),
        ));
    }
    Ok(())
}

struct Ciphertext {
    len: u64,
    hash: blake3::Hash,
}

impl Ciphertext {
    fn identify(bytes: &[u8]) -> Result<Self, VaultError> {
        let len = bytes.len() as u64;
        if !(1..=MAX_CIPHERTEXT_BYTES).contains(&len) {
            return Err(VaultError::Backend("invalid ciphertext length".into()));
        }
        Ok(Self {
            len,
            hash: blake3::hash(bytes),
        })
    }

    fn verify(&self, bytes: &[u8]) -> Result<(), VaultError> {
        let actual = blake3::hash(bytes);
        if self.len != bytes.len() as u64 || self.hash != actual {
            return Err(VaultError::IntegrityMismatch {
                expected: self.hash.to_hex().to_string(),
                actual: actual.to_hex().to_string(),
            });
        }
        Ok(())
    }
}

async fn copy_object<P, S>(
    primary: &P,
    secondary: &S,
    object: RevisionObject<'_>,
) -> Result<bool, VaultError>
where
    P: VaultBackend + ?Sized,
    S: VaultBackend + ?Sized,
{
    let domain = object.domain;
    let digest = object.digest;
    let bytes = primary.get_object(domain, digest).await?;
    let expected = Ciphertext::identify(&bytes)?;
    if secondary.head_object(domain, digest).await? == Some(expected.len) {
        match secondary.get_object(domain, digest).await {
            Ok(existing) if expected.verify(&existing).is_ok() => return Ok(false),
            Ok(_) | Err(VaultError::NotFound(_)) => {}
            Err(e) => return Err(e),
        }
    }
    secondary.put_object(domain, digest, bytes).await?;
    expected.verify(&secondary.get_object(domain, digest).await?)?;
    Ok(true)
}

/// Decrypts only the manifest and verifies each copied ciphertext before publishing the ref.
pub async fn replicate_revision_opaque<P, S, K>(
    primary: &P,
    secondary: &S,
    sanitized_keys: &K,
    case_id: &CaseId,
    revision: RevisionNumber,
    secondary_backend_id: &str,
) -> Result<ReplicationOutcome, VaultError>
where
    P: VaultBackend + ?Sized,
    S: VaultBackend + ?Sized,
    K: SanitizedKeyRing + ?Sized,
{
    let secondary_id = secondary_backend_id.trim();
    check_separation(primary, secondary, secondary_id)?;
    let meta = primary.get_vault_meta().await?;
    meta.validate()?;
    if sanitized_keys.recipient_string() != meta.sanitized_recipient {
        return Err(VaultError::Conflict(
            "sanitized key does not match the primary vault".into(),
        ));
    }
    let encrypted = primary.get_ref(case_id, revision).await?;
    let expected_ref = Ciphertext::identify(&encrypted)?;
    let manifest: CaseManifest =
        serde_json::from_slice(&sanitized_keys.decrypt_sanitized(&encrypted)?)
            .map_err(|_| VaultError::Backend("invalid encrypted manifest".into()))?;
    if manifest.case_id() != case_id || manifest.revision() != revision {
        return Err(VaultError::Conflict(
            "manifest does not match the requested revision".into(),
        ));
    }
    let objects = revision_objects(&manifest)?;
    ensure_meta(secondary, &meta).await?;
    let mut replicated_objects = 0;
    for object in objects {
        if copy_object(primary, secondary, object).await? {
            replicated_objects += 1;
        }
    }
    secondary.put_ref(case_id, revision, encrypted).await?;
    expected_ref.verify(&secondary.get_ref(case_id, revision).await?)?;

    let verified_objects = manifest.files_blake3().len();
    let proof = SecondaryReplicationProof::new(
        case_id.clone(),
        revision,
        primary.backend_id().trim(),
        secondary_id,
        verified_objects,
    )?;
    let report = ReplicationReport {
        case_id: case_id.as_str().to_owned(),
        revision: revision.get(),
        primary_backend_id: proof.primary_backend_id().to_owned(),
        secondary_backend_id: proof.secondary_backend_id().to_owned(),
        replicated_objects,
        deduplicated_objects: verified_objects - replicated_objects,
        verified_objects,
    };
    Ok(ReplicationOutcome { report, proof })
}
