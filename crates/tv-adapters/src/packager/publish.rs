use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use bytes::Bytes;
use tv_spec::{RevisionNumber, SafeRelPath, join_rel_components};

use crate::AdapterError;

static BACKUP_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

fn private_dir_builder(recursive: bool) -> DirBuilder {
    let mut builder = DirBuilder::new();
    builder.recursive(recursive);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
}

fn ensure_dir_0700_stepwise(base: &Path, rel: &Path) -> Result<PathBuf, AdapterError> {
    let mut cur = base.to_path_buf();
    if let Ok(meta) = fs::symlink_metadata(&cur) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(AdapterError::SourceIo(format!(
                "staging base is not a non-symlink directory: {}",
                cur.display()
            )));
        }
    } else {
        private_dir_builder(true)
            .create(&cur)
            .map_err(|e| AdapterError::SourceIo(format!("create staging root failed: {e}")))?;
    }

    for comp in rel.components() {
        let Component::Normal(part) = comp else {
            return Err(AdapterError::SourceIo(
                "invalid non-normal component in staging path".to_owned(),
            ));
        };
        cur.push(part);
        match fs::symlink_metadata(&cur) {
            Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => {
                return Err(AdapterError::SourceIo(format!(
                    "refusing symlink in staging path: {}",
                    cur.display()
                )));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                private_dir_builder(false).create(&cur).map_err(|err| {
                    AdapterError::SourceIo(format!("create staging dir failed: {err}"))
                })?;
            }
            Err(e) => {
                return Err(AdapterError::SourceIo(format!(
                    "stat staging dir failed: {e}"
                )));
            }
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&cur, fs::Permissions::from_mode(0o700))
                .map_err(|e| AdapterError::SourceIo(format!("chmod dir 0700 failed: {e}")))?;
        }
    }
    Ok(cur)
}

fn write_file_0600(path: &Path, bytes: &[u8]) -> Result<(), AdapterError> {
    let mut opts = OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(path)
        .map_err(|e| AdapterError::SourceIo(format!("create staged file failed: {e}")))?;
    f.write_all(bytes)
        .map_err(|e| AdapterError::SourceIo(format!("write staged file failed: {e}")))
}

#[cfg(unix)]
fn sync_directory(path: &Path) -> Result<(), AdapterError> {
    fs::File::open(path)
        .and_then(|dir| dir.sync_all())
        .map_err(|e| AdapterError::SourceIo(format!("sync staging directory failed: {e}")))
}

#[cfg(not(unix))]
fn sync_directory(_path: &Path) -> Result<(), AdapterError> {
    Ok(())
}

pub(super) fn write_staged_files_atomically(
    staging_root: &Path,
    case_id: &str,
    rev: RevisionNumber,
    files: &BTreeMap<SafeRelPath, Bytes>,
    manifest_bytes: &[u8],
    refuse_existing: bool,
) -> Result<PathBuf, AdapterError> {
    let parent = ensure_dir_0700_stepwise(staging_root, &PathBuf::from("cases").join(case_id))?;
    let final_dir = parent.join(format!("rev-{}", rev.get()));
    if refuse_existing && fs::symlink_metadata(&final_dir).is_ok() {
        return Err(AdapterError::SourceIo(format!(
            "refusing to overwrite existing stage dir: {}",
            final_dir.display()
        )));
    }

    let tmp_guard = tempfile::Builder::new()
        .prefix(".tmp-stage-")
        .tempdir_in(&parent)
        .map_err(|e| AdapterError::SourceIo(format!("create temp stage dir failed: {e}")))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(tmp_guard.path(), fs::Permissions::from_mode(0o700))
            .map_err(|e| AdapterError::SourceIo(format!("chmod temp stage dir failed: {e}")))?;
    }

    let subdirs: BTreeSet<String> = files
        .keys()
        .filter_map(|path| {
            path.as_str()
                .rsplit_once('/')
                .map(|(dir, _)| dir.to_owned())
        })
        .filter(|dir| !dir.is_empty())
        .collect();
    let builder = private_dir_builder(true);
    for dir in subdirs {
        builder
            .create(join_rel_components(tmp_guard.path(), &dir))
            .map_err(|e| {
                AdapterError::SourceIo(format!("create staging subdirectory failed: {e}"))
            })?;
    }
    for (rel, bytes) in files {
        write_file_0600(&join_rel_components(tmp_guard.path(), rel.as_str()), bytes)?;
    }
    write_file_0600(&tmp_guard.path().join("manifest.json"), manifest_bytes)?;
    sync_directory(tmp_guard.path())?;

    let had_existing = fs::symlink_metadata(&final_dir).is_ok();
    if refuse_existing && had_existing {
        return Err(AdapterError::SourceIo(format!(
            "refusing to overwrite existing stage dir: {}",
            final_dir.display()
        )));
    }
    let backup_dir = if !refuse_existing && had_existing {
        let seq = BACKUP_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let bak = parent.join(format!(
            ".bak-stage-rev-{}-{}-{seq}",
            rev.get(),
            std::process::id()
        ));
        fs::rename(&final_dir, &bak)
            .map_err(|e| AdapterError::SourceIo(format!("move existing stage dir failed: {e}")))?;
        Some(bak)
    } else {
        None
    };

    if let Err(err) = fs::rename(tmp_guard.path(), &final_dir) {
        if let Some(bak) = backup_dir {
            let _ = fs::rename(&bak, &final_dir);
        }
        return Err(AdapterError::SourceIo(format!(
            "commit staged dir failed: {err}"
        )));
    }
    let _ = tmp_guard.keep();
    if let Some(bak) = backup_dir {
        let _ = fs::remove_dir_all(&bak);
    }
    sync_directory(&parent)?;
    Ok(final_dir)
}
