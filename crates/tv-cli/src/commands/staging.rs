use std::collections::BTreeSet;
use std::fs;
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};

use serde_json::json;
use tv_adapters::hash::sha256_digest;
use tv_index::directory::{MissingDirectory, checked_directory};
use tv_index::{IndexReader, IndexedRevisionRecord, SqliteIndex};
use tv_spec::{
    ArtifactState, CaseId, CaseManifest, RevisionNumber, SafeRelPath, join_rel_components,
};
use tv_vault::DEFAULT_MAX_DECOMPRESSED_BYTES;

use super::{CommandResult, failure, invalid_argument, json_output};
use crate::paths::VaultPaths;

pub(super) fn verified(state: ArtifactState) -> bool {
    matches!(
        state,
        ArtifactState::RestoredVerified
            | ArtifactState::ReplicatedSecondary
            | ArtifactState::CleanupEligible
            | ArtifactState::Quarantined
            | ArtifactState::Cleaned
    )
}

fn stage_path(paths: &VaultPaths, id: &CaseId, revision: RevisionNumber) -> PathBuf {
    paths
        .staging_dir
        .join("cases")
        .join(id.as_str())
        .join(format!("rev-{}", revision.get()))
}

fn directory(path: &Path) -> CommandResult<Option<PathBuf>> {
    match checked_directory(path, MissingDirectory::Reject) {
        Ok(dir) => Ok(Some(dir)),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(failure(format!("refusing invalid staging directory: {e}"))),
    }
}

pub(super) fn required_directory(
    paths: &VaultPaths,
    record: &IndexedRevisionRecord,
) -> CommandResult<PathBuf> {
    directory(&stage_path(paths, &record.case_id, record.revision))?
        .ok_or_else(|| failure("staging directory is missing for the selected revision"))
}

fn regular_entry(path: &Path) -> CommandResult<fs::Metadata> {
    let metadata = path.symlink_metadata().map_err(failure)?;
    if !metadata.is_file() {
        return Err(failure("refusing symlink or non-regular file in staging"));
    }
    #[cfg(unix)]
    if std::os::unix::fs::MetadataExt::nlink(&metadata) != 1 {
        return Err(failure("refusing hard-linked file in staging"));
    }
    Ok(metadata)
}

pub(super) fn read_file(base: &Path, rel: &SafeRelPath) -> CommandResult<Vec<u8>> {
    let path = join_rel_components(base, rel.as_str());
    let parent = path
        .parent()
        .ok_or_else(|| failure("invalid staged path"))?;
    if checked_directory(parent, MissingDirectory::Reject).map_err(failure)? != parent {
        return Err(failure("staging directory changed"));
    }
    let before = regular_entry(&path)?;
    let mut open_opts = fs::OpenOptions::new();
    open_opts.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        open_opts.custom_flags(0x0020_0000);
    }
    let file = open_opts.open(&path).map_err(failure)?;
    let opened = file.metadata().map_err(failure)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (before.dev(), before.ino()) != (opened.dev(), opened.ino()) || opened.nlink() != 1 {
            return Err(failure("staged file changed while opening"));
        }
    }
    if opened.file_type().is_symlink()
        || !opened.is_file()
        || before.len().max(opened.len()) > DEFAULT_MAX_DECOMPRESSED_BYTES
    {
        return Err(failure("invalid or oversized staged file"));
    }
    let mut bytes = Vec::new();
    file.take(DEFAULT_MAX_DECOMPRESSED_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(failure)?;
    if bytes.len() as u64 > DEFAULT_MAX_DECOMPRESSED_BYTES {
        return Err(failure("oversized staged file"));
    }
    Ok(bytes)
}

pub(super) fn read_manifest(
    dir: &Path,
    record: &IndexedRevisionRecord,
) -> CommandResult<(CaseManifest, Vec<u8>)> {
    let path = SafeRelPath::parse("manifest.json").map_err(failure)?;
    let bytes = read_file(dir, &path)?;
    let digest = sha256_digest(&bytes).map_err(failure)?;
    if digest != record.manifest_sha256 {
        return Err(failure("staged manifest sha256 mismatch"));
    }
    let manifest: CaseManifest =
        serde_json::from_slice(&bytes).map_err(|_| failure("invalid staged manifest"))?;
    super::revision::validate_manifest_binding(&manifest, &record.case_id, record.revision)?;
    Ok((manifest, bytes))
}

pub(super) fn validate_tree(dir: &Path, manifest: &CaseManifest) -> CommandResult<Vec<PathBuf>> {
    let files: BTreeSet<_> = manifest
        .files_blake3()
        .keys()
        .map(|rel| join_rel_components(dir, rel.as_str()))
        .chain(std::iter::once(dir.join("manifest.json")))
        .collect();
    let mut pending = vec![dir.to_owned()];
    let mut directories = Vec::new();
    while let Some(path) = pending.pop() {
        for entry in fs::read_dir(&path).map_err(failure)? {
            let item = entry.map_err(failure)?.path();
            if item.symlink_metadata().map_err(failure)?.is_dir() {
                if !files.iter().any(|file| file.starts_with(&item)) {
                    return Err(failure("unexpected directory in staging"));
                }
                pending.push(item);
            } else {
                regular_entry(&item)?;
                if !files.contains(&item) {
                    return Err(failure("unexpected file in staging"));
                }
            }
        }
        directories.push(path);
    }
    Ok(directories)
}

fn remove_bundle(dir: &Path, manifest: &CaseManifest) -> CommandResult<()> {
    let dirs = validate_tree(dir, manifest)?;
    // Only the staged manifest's relative paths may be removed, never artifact source paths.
    for rel in manifest
        .files_blake3()
        .keys()
        .map(SafeRelPath::as_str)
        .chain(["manifest.json"])
    {
        let path = join_rel_components(dir, rel);
        let parent = path
            .parent()
            .ok_or_else(|| failure("invalid staged path"))?;
        if directory(parent)?.is_none() {
            continue;
        }
        match path.symlink_metadata() {
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(e) => return Err(failure(e)),
            Ok(_) => {
                regular_entry(&path)?;
            }
        }
        fs::remove_file(path).map_err(failure)?;
    }
    for path in dirs.iter().rev() {
        if directory(path)?.is_some() {
            fs::remove_dir(path).map_err(failure)?;
        }
    }
    Ok(())
}

pub(super) fn rollback(
    paths: &VaultPaths,
    index: &SqliteIndex,
    staged: &tv_adapters::StagedCase,
) -> CommandResult<()> {
    let manifest = &staged.manifest;
    // A post-commit checkpoint can fail after SQLite has accepted the revision.
    if index
        .get_revision_state(manifest.case_id(), manifest.revision())
        .map_err(failure)?
        .is_some()
    {
        return Ok(());
    }
    let expected = stage_path(paths, manifest.case_id(), manifest.revision());
    if expected != staged.stage_dir {
        return Err(failure("unexpected stage directory during rollback"));
    }
    if let Some(dir) = directory(&expected)? {
        remove_bundle(&dir, manifest)?;
    }
    Ok(())
}

pub(super) fn purge_one(
    paths: &VaultPaths,
    index: &SqliteIndex,
    id: &CaseId,
    revision: RevisionNumber,
) -> CommandResult<bool> {
    let Some(record) = index.get_revision(id, Some(revision)).map_err(failure)? else {
        return Err(failure("revision missing from index"));
    };
    if !verified(record.state) {
        return Ok(false);
    }
    let Some(dir) = directory(&stage_path(paths, id, revision))? else {
        return Ok(false);
    };
    let (manifest, _) = read_manifest(&dir, &record)?;
    remove_bundle(&dir, &manifest)?;
    Ok(true)
}

pub(super) fn purge(paths: &VaultPaths, case: Option<String>, as_json: bool) -> CommandResult {
    let id = case
        .map(CaseId::parse)
        .transpose()
        .map_err(invalid_argument)?;
    let index = SqliteIndex::open_readonly(&paths.index_db).map_err(failure)?;
    let mut purged = 0usize;
    for row in index.list_all_revisions().map_err(failure)? {
        if id.as_ref().is_none_or(|selected| selected == &row.case_id)
            && purge_one(paths, &index, &row.case_id, row.revision)?
        {
            purged += 1;
        }
    }
    if as_json {
        json_output(&json!({"purged":purged}))
    } else {
        Ok(format!(
            "Purged {purged} verified staging directories. Native sessions are unchanged."
        ))
    }
}
