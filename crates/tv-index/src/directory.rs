use std::fs;
use std::io::{self, ErrorKind};
use std::path::{Component, Path, PathBuf};

use tv_spec::{
    has_parent_dir_segment, has_relative_prefix_or_root, is_allowed_local_disk_path,
    strip_verbatim_disk,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MissingDirectory {
    Reject,
    Allow,
    CreatePrivate,
}

fn private_dir_builder() -> fs::DirBuilder {
    #[cfg(unix)]
    {
        let mut builder = fs::DirBuilder::new();
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder
    }
    #[cfg(not(unix))]
    {
        fs::DirBuilder::new()
    }
}

pub(crate) fn ensure_directory_component(path: &Path, missing: MissingDirectory) -> io::Result<()> {
    let meta = match path.symlink_metadata() {
        Err(e) if missing == MissingDirectory::CreatePrivate && e.kind() == ErrorKind::NotFound => {
            let builder = private_dir_builder();
            if let Err(e) = builder.create(path)
                && e.kind() != ErrorKind::AlreadyExists
            {
                return Err(e);
            }
            path.symlink_metadata()?
        }
        result => result?,
    };
    if !meta.is_dir() {
        return Err(io::Error::other("expected a non-symlink directory"));
    }
    Ok(())
}

pub fn checked_directory(path: &Path, missing: MissingDirectory) -> io::Result<PathBuf> {
    if path.as_os_str().is_empty()
        || has_parent_dir_segment(path)
        || has_relative_prefix_or_root(path)
        || (path.is_absolute() && !is_allowed_local_disk_path(path))
    {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "invalid directory path",
        ));
    }
    let mut dir = if path.is_absolute() {
        PathBuf::new()
    } else {
        let cwd = std::env::current_dir()?;
        if !is_allowed_local_disk_path(&cwd) {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "invalid working directory path",
            ));
        }
        strip_verbatim_disk(cwd.canonicalize()?)
    };
    let mut parts = path.components();
    while let Some(part) = parts.next() {
        dir.push(part);
        if !matches!(part, Component::Normal(_)) {
            continue;
        }
        #[cfg(target_os = "macos")]
        if matches!(dir.to_str(), Some("/tmp" | "/var" | "/etc")) {
            let target = Path::new("/private").join(part);
            if dir.canonicalize()? == target {
                dir = target;
            }
        }
        if let Err(e) = ensure_directory_component(&dir, missing) {
            if missing != MissingDirectory::Allow || e.kind() != ErrorKind::NotFound {
                return Err(e);
            }
            dir.pop();
            let mut resolved = strip_verbatim_disk(dir.canonicalize()?).join(part);
            resolved.extend(parts);
            return Ok(resolved);
        }
    }
    Ok(strip_verbatim_disk(dir.canonicalize()?))
}
