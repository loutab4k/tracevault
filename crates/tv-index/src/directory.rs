use std::fs;
use std::io::{self, ErrorKind};
use std::path::{Component, Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MissingDirectory {
    Reject,
    Allow,
    CreatePrivate,
}

pub(crate) fn ensure_directory_component(path: &Path, missing: MissingDirectory) -> io::Result<()> {
    let meta = match path.symlink_metadata() {
        Err(e) if missing == MissingDirectory::CreatePrivate && e.kind() == ErrorKind::NotFound => {
            let mut builder = fs::DirBuilder::new();
            #[cfg(unix)]
            std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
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
    if path.as_os_str().is_empty() || path.components().any(|c| c == Component::ParentDir) {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "invalid directory path",
        ));
    }
    let mut dir = if path.is_absolute() {
        PathBuf::new()
    } else {
        std::env::current_dir()?.canonicalize()?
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
            let mut resolved = dir.canonicalize()?.join(part);
            resolved.extend(parts);
            return Ok(resolved);
        }
    }
    dir.canonicalize()
}
