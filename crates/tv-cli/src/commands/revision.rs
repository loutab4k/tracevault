use std::collections::BTreeMap;

use bytes::Bytes;
use chrono::{SecondsFormat, Utc};
use serde_json::json;
use tv_adapters::hash::sha256_digest;
use tv_index::{IndexReader, IndexedRevisionRecord, SqliteIndex};
use tv_spec::{ArtifactState, CaseId, CaseManifest, RevisionNumber, SafeRelPath};
use tv_vault::{
    AgeRawKeyRing, AgeSanitizedKeyRing, SanitizedKeyRing, SanitizedVaultReader, UploadVerifyReport,
    VaultMeta, scrub_revision, upload_and_verify_revision_with_manifest_bytes,
};

use super::{CommandResult, failure, invalid_argument, json_output, staging};
use crate::backend::Backend;
use crate::paths::VaultPaths;

pub(super) fn existing_index(paths: &VaultPaths) -> CommandResult<SqliteIndex> {
    if !paths.index_db.try_exists().map_err(failure)? {
        return Err(failure(
            "archive index is missing. Run tracevault collect or tracevault sync first.",
        ));
    }
    SqliteIndex::open(&paths.index_db).map_err(failure)
}

pub(super) fn indexed_revision(
    index: &SqliteIndex,
    case_id: &CaseId,
    rev_opt: Option<u32>,
) -> Result<IndexedRevisionRecord, (u8, String)> {
    let rev_param = rev_opt
        .map(RevisionNumber::new)
        .transpose()
        .map_err(|e| (2, e.to_string()))?;
    index
        .get_revision(case_id, rev_param)
        .map_err(|e| (1, e.to_string()))?
        .ok_or_else(|| (1, format!("case or revision not found: {case_id}")))
}

pub(super) async fn verified_meta(
    vault: &Backend,
    san_keys: &AgeSanitizedKeyRing,
) -> Result<VaultMeta, (u8, String)> {
    let meta = vault
        .get_vault_meta()
        .await
        .map_err(|e| (1, format!("read vault.meta.json failed: {e}")))?;
    meta.validate().map_err(failure)?;
    if meta.format_version != "0.2" || meta.hash_algorithm != "blake3" {
        return Err(failure("unsupported vault format or hash algorithm"));
    }
    if meta.sanitized_recipient != san_keys.recipient_string() {
        return Err((
            1,
            "vault.meta.json recipients do not match local split-key files".to_owned(),
        ));
    }
    Ok(meta)
}

pub(super) async fn verified_ref(
    vault: &Backend,
    san_keys: &AgeSanitizedKeyRing,
    rev_rec: &IndexedRevisionRecord,
) -> Result<(CaseManifest, Bytes), (u8, String)> {
    let case_id = &rev_rec.case_id;
    let rev = rev_rec.revision;
    let ref_ct = vault
        .get_ref(case_id, rev)
        .await
        .map_err(|e| (1, e.to_string()))?;
    let ref_plain = san_keys
        .decrypt_sanitized(&ref_ct)
        .map_err(|e| (1, e.to_string()))?;
    let actual_ref_sha = sha256_digest(&ref_plain).map_err(|e| (1, e.to_string()))?;
    if actual_ref_sha != rev_rec.manifest_sha256 {
        return Err((
            1,
            format!(
                "vault ref manifest sha256 mismatch: expected {}, got {}",
                rev_rec.manifest_sha256.as_str(),
                actual_ref_sha.as_str()
            ),
        ));
    }
    let manifest: CaseManifest =
        serde_json::from_slice(&ref_plain).map_err(|_| failure("invalid vault ref manifest"))?;
    validate_manifest_binding(&manifest, case_id, rev)?;
    Ok((manifest, ref_ct))
}

pub(super) fn validate_manifest_binding(
    manifest: &CaseManifest,
    expected_case_id: &CaseId,
    expected_rev: RevisionNumber,
) -> Result<(), (u8, String)> {
    if manifest.case_id() != expected_case_id {
        return Err((
            1,
            format!(
                "manifest case_id mismatch: expected {}, got {}",
                expected_case_id.as_str(),
                manifest.case_id().as_str()
            ),
        ));
    }
    if manifest.revision() != expected_rev {
        return Err((
            1,
            format!(
                "manifest revision mismatch: expected rev-{}, got rev-{}",
                expected_rev.get(),
                manifest.revision().get()
            ),
        ));
    }
    if manifest.files_blake3().is_empty() {
        return Err((1, "manifest files_blake3 must not be empty".to_owned()));
    }
    if manifest.files_blake3().len() != manifest.files_sha256().len()
        || !manifest
            .files_blake3()
            .keys()
            .all(|k| manifest.files_sha256().contains_key(k))
    {
        return Err((
            1,
            "manifest files_blake3 and files_sha256 key sets do not match".to_owned(),
        ));
    }
    Ok(())
}

struct StagedBundle {
    manifest: CaseManifest,
    manifest_bytes: Vec<u8>,
    files: BTreeMap<SafeRelPath, Bytes>,
}

fn load_staged_bundle(
    paths: &VaultPaths,
    rev_rec: &IndexedRevisionRecord,
) -> CommandResult<StagedBundle> {
    let dir = staging::required_directory(paths, rev_rec)?;
    let (manifest, manifest_bytes) = staging::read_manifest(&dir, rev_rec)?;
    if manifest.classification() != rev_rec.original_classification
        || rev_rec.classification != rev_rec.classification.ratchet(manifest.classification())
    {
        return Err(failure(
            "staged manifest classification does not match indexed policy",
        ));
    }
    staging::validate_tree(&dir, &manifest)?;
    let mut files = BTreeMap::new();
    for rel in manifest.files_blake3().keys() {
        files.insert(rel.clone(), Bytes::from(staging::read_file(&dir, rel)?));
    }
    Ok(StagedBundle {
        manifest,
        manifest_bytes,
        files,
    })
}

async fn verify_vault_split_keys(
    vault: &Backend,
    san_keys: &AgeSanitizedKeyRing,
    raw_keys: &AgeRawKeyRing,
) -> Result<(), (u8, String)> {
    if san_keys.recipient_string() == raw_keys.recipient_string() {
        return Err((
            1,
            "split-key violation: sanitized and raw keys must be distinct".to_owned(),
        ));
    }
    let meta = verified_meta(vault, san_keys).await?;
    if meta.raw_recipient != raw_keys.recipient_string() {
        return Err((
            1,
            "vault.meta.json recipients do not match local split-key files".to_owned(),
        ));
    }
    Ok(())
}

pub(super) async fn upload(
    paths: &VaultPaths,
    index: &SqliteIndex,
    record: &IndexedRevisionRecord,
    purge: bool,
) -> CommandResult<UploadVerifyReport> {
    if !matches!(
        record.state,
        ArtifactState::Distilled
            | ArtifactState::UploadedPrimary
            | ArtifactState::RestoredVerified
            | ArtifactState::ReplicatedSecondary
    ) {
        return Err(failure(format!(
            "refusing upload-and-verify from revision state {}",
            record.state.as_str()
        )));
    }
    let StagedBundle {
        manifest,
        manifest_bytes,
        files,
    } = load_staged_bundle(paths, record)?;
    let (vault, san_keys) = super::open_primary(paths)?;
    let raw_keys = AgeRawKeyRing::load_file(&paths.raw_key).map_err(failure)?;
    verify_vault_split_keys(&vault, &san_keys, &raw_keys).await?;
    let (report, proof) = upload_and_verify_revision_with_manifest_bytes(
        &vault,
        &san_keys,
        &raw_keys,
        &manifest,
        &manifest_bytes,
        &files,
    )
    .await
    .map_err(failure)?;
    let verified_at = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);
    index
        .complete_primary_verification(
            &record.case_id,
            record.revision,
            &report.sanitized_objects,
            proof.snapshot_id(),
            &verified_at,
        )
        .map_err(failure)?;
    if purge {
        staging::purge_one(paths, index, &record.case_id, record.revision)?;
    }
    Ok(report)
}

pub(super) async fn cmd_upload_and_verify(
    paths: &VaultPaths,
    case_id_str: &str,
    rev_opt: Option<u32>,
    purge: bool,
    as_json: bool,
) -> CommandResult {
    let case_id = CaseId::parse(case_id_str).map_err(invalid_argument)?;
    let index = existing_index(paths)?;
    let record = indexed_revision(&index, &case_id, rev_opt)?;
    let report = upload(paths, &index, &record, purge).await?;
    if as_json {
        return json_output(&report);
    }
    Ok(format!(
        "Uploaded and verified {} rev-{} ({} uploaded, {} deduplicated, {} verified)",
        report.case_id,
        report.revision,
        report.uploaded_objects,
        report.deduplicated_objects,
        report.verified_objects
    ))
}

pub(super) async fn cmd_scrub(
    paths: &VaultPaths,
    case_id_str: &str,
    rev_opt: Option<u32>,
    as_json: bool,
) -> Result<String, (u8, String)> {
    let case_id = CaseId::parse(case_id_str).map_err(|e| (2, e.to_string()))?;
    let index = SqliteIndex::open_readonly(&paths.index_db).map_err(|e| (1, e.to_string()))?;
    let rev_rec = indexed_revision(&index, &case_id, rev_opt)?;
    let rev = rev_rec.revision;

    let (vault, san_keys) = super::open_primary(paths)?;
    let raw_keys = AgeRawKeyRing::load_file(&paths.raw_key).map_err(|e| (1, e.to_string()))?;
    verify_vault_split_keys(&vault, &san_keys, &raw_keys).await?;

    let (manifest, _) = verified_ref(&vault, &san_keys, &rev_rec).await?;
    let verified = scrub_revision(&vault, &san_keys, &raw_keys, &manifest)
        .await
        .map_err(|e| (1, e.to_string()))?;
    if as_json {
        json_output(&json!({
            "case_id": case_id.as_str(),
            "revision": rev.get(),
            "verified_objects": verified,
            "ok": true,
        }))
    } else {
        Ok(format!(
            "Scrubbed {} rev-{}: {verified} objects verified ok",
            case_id.as_str(),
            rev.get()
        ))
    }
}
