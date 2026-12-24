use std::fs::{self, Metadata};
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};

use tv_index::directory::{MissingDirectory, checked_directory};
use tv_spec::{has_relative_prefix_or_root, is_allowed_local_disk_path, strip_verbatim_disk};

use crate::DaemonError;

pub(crate) fn resolve_config_path(path: &Path) -> Result<PathBuf, DaemonError> {
    if path.as_os_str().is_empty()
        || path.components().any(|part| part == Component::ParentDir)
        || has_relative_prefix_or_root(path)
        || (path.is_absolute() && !is_allowed_local_disk_path(path))
    {
        return Err(DaemonError::Path);
    }
    let path: PathBuf = std::path::absolute(path)?.components().collect();
    if !is_allowed_local_disk_path(&path) {
        return Err(DaemonError::Path);
    }
    for ancestor in path.ancestors() {
        let meta = match ancestor.symlink_metadata() {
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            result => result?,
        };
        if ancestor == path && meta.is_symlink() {
            return Err(DaemonError::Path);
        }
        let mut resolved = strip_verbatim_disk(ancestor.canonicalize()?);
        if ancestor != path {
            if !resolved.is_dir() {
                return Err(DaemonError::Path);
            }
            resolved.push(path.strip_prefix(ancestor).map_err(|_| DaemonError::Path)?);
        }
        return Ok(resolved);
    }
    Err(DaemonError::Path)
}

pub(crate) fn reject_vault_links(
    path: &Path,
    primary: &Path,
    secondary: Option<&Path>,
) -> Result<(), DaemonError> {
    if has_relative_prefix_or_root(path)
        || (path.is_absolute() && !is_allowed_local_disk_path(path))
    {
        return Err(DaemonError::Path);
    }
    let path = std::path::absolute(path)?;
    if !is_allowed_local_disk_path(&path) {
        return Err(DaemonError::Path);
    }
    for ancestor in path.ancestors().skip(1) {
        let meta = match ancestor.symlink_metadata() {
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            result => result?,
        };
        if meta.is_symlink() {
            let parent =
                strip_verbatim_disk(ancestor.parent().ok_or(DaemonError::Path)?.canonicalize()?);
            if parent.starts_with(primary) || secondary.is_some_and(|root| parent.starts_with(root))
            {
                return Err(DaemonError::Path);
            }
        }
    }
    Ok(())
}

pub(crate) fn checked_file(path: &Path) -> Result<Option<Metadata>, DaemonError> {
    let parent = path.parent().ok_or(DaemonError::Path)?;
    match checked_directory(parent, MissingDirectory::Reject) {
        Ok(_) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(DaemonError::Path),
    }
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() => {
            #[cfg(unix)]
            if std::os::unix::fs::MetadataExt::nlink(&meta) != 1 {
                return Err(DaemonError::Path);
            }
            Ok(Some(meta))
        }
        Ok(_) => Err(DaemonError::Path),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

pub(crate) fn open_checked(path: &Path) -> Result<(fs::File, Metadata), DaemonError> {
    let before = checked_file(path)?
        .ok_or(ErrorKind::NotFound)
        .map_err(std::io::Error::from)?;
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.custom_flags(0x0020_0000);
    }
    let file = opts.open(path)?;
    let opened = file.metadata()?;
    let after = checked_file(path)?.ok_or(DaemonError::Path)?;
    if opened.file_type().is_symlink()
        || !opened.is_file()
        || before.file_type() != opened.file_type()
        || after.file_type() != opened.file_type()
    {
        return Err(DaemonError::Path);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if opened.nlink() != 1
            || [before, after]
                .iter()
                .any(|entry| (entry.dev(), entry.ino()) != (opened.dev(), opened.ino()))
        {
            return Err(DaemonError::Path);
        }
    }
    Ok((file, opened))
}
