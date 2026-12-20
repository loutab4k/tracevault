use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path, PathBuf};

use bytes::Bytes;
use chrono::{SecondsFormat, Utc};
use serde_json::json;
use tv_adapters::hash::sha256_digest;
use tv_index::{IndexReader, IndexWriter, IndexedRevisionRecord, SqliteIndex};
use tv_spec::{ArtifactState, CaseId, CaseManifest, RevisionNumber, SafeRelPath, TransitionGuards};
use tv_vault::{
    AgeRawKeyRing, AgeSanitizedKeyRing, OpenDalVault, SanitizedKeyRing, SanitizedVaultReader,
    VaultMeta, scrub_revision, upload_and_verify_revision,
};

use crate::paths::{VaultPaths, ensure_vault_initialized};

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
    vault: &OpenDalVault,
    san_keys: &AgeSanitizedKeyRing,
) -> Result<VaultMeta, (u8, String)> {
    let meta = vault
        .get_vault_meta()
        .await
        .map_err(|e| (1, format!("read vault.meta.json failed: {e}")))?;
    let raw = meta.raw_recipient.trim();
    if raw.is_empty()
        || meta.sanitized_recipient != san_keys.recipient_string()
        || meta.sanitized_recipient == raw
    {
        return Err((
            1,
            "vault.meta.json recipients do not match local split-key files".to_owned(),
        ));
    }
    Ok(meta)
}

pub(super) async fn verified_ref(
    vault: &OpenDalVault,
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
        serde_json::from_slice(&ref_plain).map_err(|e| (1, format!("parse ref manifest: {e}")))?;
    validate_manifest_binding(&manifest, case_id, rev)?;
    Ok((manifest, ref_ct))
}

fn verify_dir_tree_no_symlinks(dir: &Path) -> Result<(), (u8, String)> {
    let meta = fs::symlink_metadata(dir)
        .map_err(|e| (1, format!("stat staged dir {} failed: {e}", dir.display())))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err((
            1,
            format!("refusing symlink or non-directory at {}", dir.display()),
        ));
    }
    let entries = fs::read_dir(dir)
        .map_err(|e| (1, format!("read staged dir {} failed: {e}", dir.display())))?;
    for entry in entries {
        let entry = entry.map_err(|e| (1, format!("read dir entry failed: {e}")))?;
        let path = entry.path();
        let entry_meta = fs::symlink_metadata(&path).map_err(|e| {
            (
                1,
                format!("stat staged entry {} failed: {e}", path.display()),
            )
        })?;
        if entry_meta.file_type().is_symlink() {
            return Err((
                1,
                format!("refusing symlink inside staging dir: {}", path.display()),
            ));
        }
        if entry_meta.is_dir() {
            verify_dir_tree_no_symlinks(&path)?;
        } else if !entry_meta.is_file() {
            return Err((
                1,
                format!(
                    "refusing non-regular entry in staging dir: {}",
                    path.display()
                ),
            ));
        }
    }
    Ok(())
}

fn read_regular_rel_file(base: &Path, rel: &SafeRelPath) -> Result<Vec<u8>, (u8, String)> {
    let mut cur = base.to_path_buf();
    for comp in Path::new(rel.as_str()).components() {
        let Component::Normal(part) = comp else {
            return Err((1, format!("invalid staged relative path: {}", rel.as_str())));
        };
        cur.push(part);
        let meta = fs::symlink_metadata(&cur)
            .map_err(|e| (1, format!("stat staged {}: {e}", rel.as_str())))?;
        if meta.file_type().is_symlink() {
            return Err((1, format!("refusing symlink at staged {}", rel.as_str())));
        }
    }
    let meta = fs::symlink_metadata(&cur)
        .map_err(|e| (1, format!("stat staged {}: {e}", rel.as_str())))?;
    if !meta.is_file() {
        return Err((
            1,
            format!("staged path is not a regular file: {}", rel.as_str()),
        ));
    }
    fs::read(&cur).map_err(|e| (1, format!("read staged {}: {e}", rel.as_str())))
}

fn validate_manifest_binding(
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

fn resolve_stage_dir_no_symlinks(
    staging_root: &Path,
    case_id: &CaseId,
    rev: RevisionNumber,
) -> Result<PathBuf, (u8, String)> {
    let rev_name = format!("rev-{}", rev.get());
    let mut cur = staging_root.to_path_buf();
    let root_meta = fs::symlink_metadata(&cur).map_err(|e| {
        (
            1,
            format!("stat staging root {} failed: {e}", cur.display()),
        )
    })?;
    if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
        return Err((
            1,
            format!("refusing symlink or non-directory at {}", cur.display()),
        ));
    }
    for segment in ["cases", case_id.as_str(), rev_name.as_str()] {
        cur.push(segment);
        let meta = fs::symlink_metadata(&cur)
            .map_err(|e| (1, format!("stat staged dir {} failed: {e}", cur.display())))?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err((
                1,
                format!("refusing symlink or non-directory at {}", cur.display()),
            ));
        }
    }
    Ok(cur)
}

fn load_staged_bundle(
    paths: &VaultPaths,
    rev_rec: &IndexedRevisionRecord,
) -> Result<(CaseManifest, BTreeMap<SafeRelPath, Bytes>), (u8, String)> {
    let stage_dir =
        resolve_stage_dir_no_symlinks(&paths.staging_dir, &rev_rec.case_id, rev_rec.revision)?;
    verify_dir_tree_no_symlinks(&stage_dir)?;
    let manifest_rel = SafeRelPath::parse("manifest.json").map_err(|e| (1, e.to_string()))?;
    let manifest_bytes = read_regular_rel_file(&stage_dir, &manifest_rel)?;
    let actual_manifest_sha = sha256_digest(&manifest_bytes).map_err(|e| (1, e.to_string()))?;
    if actual_manifest_sha != rev_rec.manifest_sha256 {
        return Err((
            1,
            format!(
                "staged manifest sha256 mismatch: expected {}, got {}",
                rev_rec.manifest_sha256.as_str(),
                actual_manifest_sha.as_str()
            ),
        ));
    }
    let manifest: CaseManifest = serde_json::from_slice(&manifest_bytes)
        .map_err(|e| (1, format!("parse staged manifest failed: {e}")))?;
    validate_manifest_binding(&manifest, &rev_rec.case_id, rev_rec.revision)?;
    if manifest.classification() != rev_rec.classification {
        return Err((
            1,
            "staged manifest classification does not match indexed classification".to_owned(),
        ));
    }
    let mut files = BTreeMap::new();
    for rel in manifest.files_blake3().keys() {
        let data = read_regular_rel_file(&stage_dir, rel)?;
        files.insert(rel.clone(), Bytes::from(data));
    }
    Ok((manifest, files))
}

async fn verify_vault_split_keys(
    vault: &OpenDalVault,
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

pub(super) async fn cmd_upload_and_verify(
    paths: &VaultPaths,
    case_id_str: &str,
    rev_opt: Option<u32>,
    as_json: bool,
) -> Result<String, (u8, String)> {
    ensure_vault_initialized(paths).await.map_err(|e| (1, e))?;
    let case_id = CaseId::parse(case_id_str).map_err(|e| (2, e.to_string()))?;
    let index = SqliteIndex::open(&paths.index_db).map_err(|e| (1, e.to_string()))?;
    let rev_rec = indexed_revision(&index, &case_id, rev_opt)?;
    let rev = rev_rec.revision;

    let curr_state = index
        .get_revision_state(&case_id, rev)
        .map_err(|e| (1, e.to_string()))?
        .ok_or_else(|| (1, "revision missing in index".to_owned()))?;
    match curr_state {
        ArtifactState::Distilled
        | ArtifactState::UploadedPrimary
        | ArtifactState::RestoredVerified
        | ArtifactState::ReplicatedSecondary => {}
        other => {
            return Err((
                1,
                format!(
                    "refusing upload-and-verify from revision state {}",
                    other.as_str()
                ),
            ));
        }
    }

    let (manifest, files) = load_staged_bundle(paths, &rev_rec)?;
    let vault =
        OpenDalVault::fs("primary", paths.vault_dir.clone()).map_err(|e| (1, e.to_string()))?;
    let san_keys =
        AgeSanitizedKeyRing::load_file(&paths.sanitized_key).map_err(|e| (1, e.to_string()))?;
    let raw_keys = AgeRawKeyRing::load_file(&paths.raw_key).map_err(|e| (1, e.to_string()))?;
    verify_vault_split_keys(&vault, &san_keys, &raw_keys).await?;

    let (report, proof) =
        upload_and_verify_revision(&vault, &san_keys, &raw_keys, &manifest, &files)
            .await
            .map_err(|e| (1, e.to_string()))?;
    index
        .update_sanitized_objects(&case_id, rev, &report.sanitized_objects)
        .map_err(|e| (1, e.to_string()))?;

    let base_guards = TransitionGuards {
        link_confidence: manifest.link_confidence(),
        restore_verified: false,
        replicated_secondary: false,
        native_delete_supported: false,
    };
    if curr_state == ArtifactState::Distilled {
        index
            .transition_revision_state(&case_id, rev, ArtifactState::UploadedPrimary, base_guards)
            .map_err(|e| (1, e.to_string()))?;
    }
    if matches!(
        curr_state,
        ArtifactState::Distilled | ArtifactState::UploadedPrimary
    ) {
        index
            .transition_revision_state(
                &case_id,
                rev,
                ArtifactState::RestoredVerified,
                TransitionGuards {
                    restore_verified: true,
                    ..base_guards
                },
            )
            .map_err(|e| (1, e.to_string()))?;
    }
    let verified_at = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);
    index
        .record_verification_metadata(&case_id, rev, proof.snapshot_id(), &verified_at)
        .map_err(|e| (1, e.to_string()))?;

    if as_json {
        Ok(serde_json::to_string_pretty(&report).unwrap_or_default())
    } else {
        Ok(format!(
            "Uploaded and verified {} rev-{} (snapshot {}, {} uploaded, {} dedup, {} verified -> restored_verified)",
            report.case_id,
            report.revision,
            report.snapshot_id,
            report.uploaded_objects,
            report.deduplicated_objects,
            report.verified_objects
        ))
    }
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
        Ok(serde_json::to_string_pretty(&json!({
            "case_id": case_id.as_str(),
            "revision": rev.get(),
            "verified_objects": verified,
            "ok": true,
        }))
        .unwrap_or_default())
    } else {
        Ok(format!(
            "Scrubbed {} rev-{}: {verified} objects verified ok",
            case_id.as_str(),
            rev.get()
        ))
    }
}
