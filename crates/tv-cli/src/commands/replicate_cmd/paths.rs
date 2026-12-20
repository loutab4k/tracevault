use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use tv_index::directory::{MissingDirectory, checked_directory};

use super::{CommandResult, failure, invalid_argument};

pub(super) fn separate_destination(primary: &Path, secondary: &Path) -> CommandResult<PathBuf> {
    let dest = checked_directory(secondary, MissingDirectory::Allow).map_err(invalid_argument)?;
    let source = primary.canonicalize().map_err(failure)?;
    if primary.to_str().is_none() || dest.to_str().is_none() {
        return Err(invalid_argument("vault directories must use UTF-8 paths"));
    }
    if source.starts_with(&dest) || dest.starts_with(&source) {
        return Err(invalid_argument(
            "primary and secondary vault directories must not overlap",
        ));
    }
    Ok(dest)
}

pub(super) fn prepare_destination(dest: &Path) -> CommandResult<PathBuf> {
    let dir = checked_directory(dest, MissingDirectory::CreatePrivate).map_err(failure)?;
    if dir != dest {
        return Err(invalid_argument("secondary vault directory changed"));
    }
    Ok(dir)
}

pub(super) fn check_entry(root: &Path, relative: &str) -> CommandResult<()> {
    let mut path = root.to_path_buf();
    let mut parts = Path::new(relative).iter().peekable();
    while let Some(part) = parts.next() {
        path.push(part);
        let meta = match path.symlink_metadata() {
            Ok(meta) => meta,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(failure(e)),
        };
        let leaf = parts.peek().is_none();
        if (leaf && !meta.is_file()) || (!leaf && !meta.is_dir()) {
            return Err(invalid_argument("refusing symlink or invalid vault entry"));
        }
        #[cfg(unix)]
        if leaf && std::os::unix::fs::MetadataExt::nlink(&meta) > 1 {
            return Err(invalid_argument("refusing hard-linked vault entry"));
        }
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use std::fs;
    use std::os::unix::fs::symlink;

    use tempfile::TempDir;

    use super::{prepare_destination, separate_destination};

    #[test]
    fn rechecks_ancestors_before_creating_the_secondary() -> Result<(), Box<dyn std::error::Error>>
    {
        let local = TempDir::new()?;
        let external = TempDir::new()?;
        let primary = local.path().join("primary");
        fs::create_dir(&primary)?;
        let parent = local.path().join("parent");
        let dest = separate_destination(&primary, &parent.join("secondary"))
            .map_err(|(_, message)| message)?;
        symlink(external.path(), parent)?;
        assert!(prepare_destination(&dest).is_err());
        assert_eq!(fs::read_dir(external.path())?.count(), 0);
        Ok(())
    }
}
