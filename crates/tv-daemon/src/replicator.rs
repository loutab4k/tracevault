use std::path::Path;

use bytes::Bytes;
use opendal::{ErrorKind, Operator};
use serde::{Deserialize, Serialize};
use tv_spec::{CaseId, CaseManifest, RevisionNumber, SecondaryReplicationProof};
use tv_vault::{
    AgeSanitizedKeyRing, SanitizedKeyRing, VaultMeta, domain_for_staged_path, object_rel_path,
    ref_rel_path,
};

use crate::{
    DaemonError, OpaqueCasStore,
    cas_store::{MAX_META, META, check_dir, check_key_binding, checked_file, match_recipients},
};

pub(crate) const PRIMARY: &str = "primary";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplicationReport {
    pub case_id: String,
    pub revision: u32,
    pub primary_backend_id: String,
    pub secondary_backend_id: String,
    pub replicated_objects: usize,
    pub deduplicated_objects: usize,
    pub verified_objects: usize,
}

pub(crate) fn secondary_id(id: &str) -> Result<&str, DaemonError> {
    let id = id.trim();
    if id.is_empty() || id == PRIMARY {
        return Err(DaemonError::Invalid);
    }
    Ok(id)
}

pub(crate) fn check_separation(primary: &Path, secondary: &Path) -> Result<(), DaemonError> {
    if primary.starts_with(secondary) || secondary.starts_with(primary) {
        return Err(DaemonError::Invalid);
    }
    Ok(())
}

fn validate_secondary(primary: &OpaqueCasStore, secondary: &Operator) -> Result<(), DaemonError> {
    if secondary.info().scheme() == "fs" {
        let root = secondary.info().root();
        let other = Path::new(&root);
        check_dir(other, false)?;
        check_dir(primary.root(), false)?;
        check_separation(&primary.root().canonicalize()?, &other.canonicalize()?)?;
    }
    Ok(())
}

fn guard_secondary(op: &Operator, rel: &str, write: bool) -> Result<(), DaemonError> {
    if op.info().scheme() == "fs" {
        checked_file(&Path::new(&op.info().root()).join(rel), write)?;
    }
    Ok(())
}

async fn read_secondary(
    op: &Operator,
    rel: &str,
    limit: usize,
) -> Result<Option<Bytes>, DaemonError> {
    guard_secondary(op, rel, false)?;
    let len = match op.stat(rel).await {
        Ok(meta) => meta.content_length(),
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    if len > limit as u64 {
        return Err(DaemonError::TooLarge);
    }
    if len == 0 {
        return Ok(Some(Bytes::new()));
    }
    guard_secondary(op, rel, false)?;
    let bytes = op.read_with(rel).range(0..len).await?.to_bytes();
    if bytes.len() as u64 != len {
        return Err(DaemonError::Verification);
    }
    Ok(Some(bytes))
}

fn verify_secondary_meta(bytes: &[u8], meta: &VaultMeta) -> Result<(), DaemonError> {
    let stored = serde_json::from_slice(bytes).map_err(|_| DaemonError::Verification)?;
    match_recipients(&stored, meta)
}

async fn ensure_meta(op: &Operator, meta: &VaultMeta) -> Result<(), DaemonError> {
    if let Some(bytes) = read_secondary(op, META, MAX_META).await? {
        return verify_secondary_meta(&bytes, meta);
    }
    guard_secondary(op, META, true)?;
    if let Err(error) = op
        .write_with(META, serde_json::to_vec(meta)?)
        .if_not_exists(true)
        .await
        && !matches!(
            error.kind(),
            ErrorKind::ConditionNotMatch | ErrorKind::AlreadyExists
        )
    {
        return Err(error.into());
    }
    let bytes = read_secondary(op, META, MAX_META)
        .await?
        .ok_or(DaemonError::Verification)?;
    verify_secondary_meta(&bytes, meta)
}

async fn matches_ciphertext(
    op: &Operator,
    rel: &str,
    hash: blake3::Hash,
    len: usize,
) -> Result<bool, DaemonError> {
    match read_secondary(op, rel, len).await {
        Ok(Some(bytes)) => Ok(bytes.len() == len && blake3::hash(&bytes) == hash),
        Ok(None) | Err(DaemonError::TooLarge) => Ok(false),
        Err(e) => Err(e),
    }
}

async fn copy_verified(
    op: &Operator,
    rel: &str,
    bytes: Bytes,
    deduplicate: bool,
) -> Result<bool, DaemonError> {
    let hash = blake3::hash(&bytes);
    let len = bytes.len();
    let matched = deduplicate && matches_ciphertext(op, rel, hash, len).await?;
    if !matched {
        guard_secondary(op, rel, true)?;
        op.write(rel, bytes).await?;
    }
    if !matches_ciphertext(op, rel, hash, len).await? {
        return Err(DaemonError::Verification);
    }
    Ok(matched)
}

fn require_ciphertext(bytes: &[u8]) -> Result<(), DaemonError> {
    if bytes.is_empty() {
        return Err(std::io::Error::from(std::io::ErrorKind::InvalidData).into());
    }
    Ok(())
}

fn parse_manifest(
    keys: &AgeSanitizedKeyRing,
    encrypted: &[u8],
    id: &CaseId,
    rev: RevisionNumber,
) -> Result<CaseManifest, DaemonError> {
    let manifest: CaseManifest = serde_json::from_slice(&keys.decrypt_sanitized(encrypted)?)?;
    if manifest.case_id() != id
        || manifest.revision() != rev
        || manifest.files_blake3().is_empty()
        || !manifest
            .files_blake3()
            .keys()
            .eq(manifest.files_sha256().keys())
    {
        return Err(DaemonError::Invalid);
    }
    Ok(manifest)
}

pub async fn replicate_revision_opaque(
    primary: &OpaqueCasStore,
    secondary: &Operator,
    secondary_backend_id: &str,
    sanitized_keys: &AgeSanitizedKeyRing,
    case_id: &CaseId,
    revision: RevisionNumber,
) -> Result<(ReplicationReport, SecondaryReplicationProof), DaemonError> {
    let id = secondary_id(secondary_backend_id)?;
    validate_secondary(primary, secondary)?;
    let requested = case_id.clone();
    let recipient = sanitized_keys.recipient_string();
    let (meta, encrypted) = primary
        .run(move |store| {
            let meta = store.get_vault_meta()?;
            check_key_binding(&meta, &recipient)?;
            Ok((meta, store.get_ref(&requested, revision)?))
        })
        .await?;
    require_ciphertext(&encrypted)?;
    let manifest = parse_manifest(sanitized_keys, &encrypted, case_id, revision)?;
    ensure_meta(secondary, &meta).await?;
    let mut report = ReplicationReport {
        case_id: case_id.as_str().to_owned(),
        revision: revision.get(),
        primary_backend_id: PRIMARY.to_owned(),
        secondary_backend_id: id.to_owned(),
        replicated_objects: 0,
        deduplicated_objects: 0,
        verified_objects: 0,
    };
    for (rel, digest) in manifest.files_blake3() {
        let domain = domain_for_staged_path(rel)?;
        let path = object_rel_path(domain, digest);
        let digest = digest.clone();
        let bytes = primary
            .run(move |store| store.get_object(domain, &digest))
            .await?;
        require_ciphertext(&bytes)?;
        if copy_verified(secondary, &path, bytes, true).await? {
            report.deduplicated_objects += 1;
        } else {
            report.replicated_objects += 1;
        }
        report.verified_objects += 1;
    }
    copy_verified(
        secondary,
        &ref_rel_path(case_id, revision),
        encrypted,
        false,
    )
    .await?;
    let proof = SecondaryReplicationProof::new(
        case_id.clone(),
        revision,
        PRIMARY,
        id,
        report.verified_objects,
    )?;
    Ok((report, proof))
}
