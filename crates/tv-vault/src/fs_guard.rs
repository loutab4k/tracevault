use std::fs::{self, File, Metadata};
use std::io::{self, ErrorKind};
use std::path::{Component, Path, PathBuf};
#[cfg(unix)]
use std::sync::Arc;

use tv_spec::{has_relative_prefix_or_root, is_allowed_local_disk_path, strip_verbatim_disk};

use crate::VaultError;

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};

#[cfg(unix)]
pub(crate) type VaultLock = File;

#[cfg(not(unix))]
pub(crate) struct VaultLock {
    _file: Option<File>,
}

#[derive(Debug, Clone)]
pub(crate) struct FsRoot {
    path: PathBuf,
    #[cfg(unix)]
    directory: Arc<File>,
}

fn private_dir_builder() -> fs::DirBuilder {
    #[cfg(unix)]
    {
        let mut builder = fs::DirBuilder::new();
        builder.mode(0o700);
        builder
    }
    #[cfg(not(unix))]
    {
        fs::DirBuilder::new()
    }
}

pub(crate) fn open_regular_readonly(path: &Path) -> io::Result<File> {
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_FLAG_OPEN_REPARSE_POINT prevents following a symlink/junction swapped in at open.
        opts.custom_flags(0x0020_0000);
    }
    let file = opts.open(path)?;
    let meta = file.metadata()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(io::Error::other("expected regular non-symlink vault file"));
    }
    Ok(file)
}

#[cfg(not(unix))]
fn vault_has_entries(root: &Path) -> bool {
    ["vault.meta.json", "objects", "refs", "proofs"]
        .iter()
        .any(|name| root.join(name).symlink_metadata().is_ok())
}

#[cfg(not(unix))]
fn open_lock_file(root: &Path, create: bool) -> io::Result<Option<File>> {
    let path = root.join(".vault.lock");
    let open_existing = |write: bool| -> io::Result<File> {
        let mut opts = fs::OpenOptions::new();
        opts.read(true).write(write);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            opts.custom_flags(0x0020_0000);
        }
        opts.open(&path)
    };
    let file = match open_existing(create) {
        Ok(file) => file,
        Err(e) if !create && e.kind() == ErrorKind::NotFound => {
            if !vault_has_entries(root) {
                return Ok(None);
            }
            let mut seed = fs::OpenOptions::new();
            seed.read(true).write(true).create_new(true);
            #[cfg(windows)]
            {
                use std::os::windows::fs::OpenOptionsExt;
                seed.custom_flags(0x0020_0000);
            }
            match seed.open(&path) {
                Ok(created) => {
                    drop(created);
                    open_existing(false)?
                }
                Err(err) if err.kind() == ErrorKind::AlreadyExists => open_existing(false)?,
                Err(err) if err.kind() == ErrorKind::PermissionDenied => return Ok(None),
                Err(err) => return Err(err),
            }
        }
        Err(e) if create && e.kind() == ErrorKind::NotFound => {
            let mut opts = fs::OpenOptions::new();
            opts.read(true).write(true).create_new(true);
            #[cfg(windows)]
            {
                use std::os::windows::fs::OpenOptionsExt;
                opts.custom_flags(0x0020_0000);
            }
            match opts.open(&path) {
                Ok(file) => file,
                Err(err) if err.kind() == ErrorKind::AlreadyExists => open_existing(true)?,
                Err(err) => return Err(err),
            }
        }
        Err(e) => return Err(e),
    };
    let meta = file.metadata()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(io::Error::other("invalid vault lock file"));
    }
    Ok(Some(file))
}

impl From<io::Error> for VaultError {
    fn from(error: io::Error) -> Self {
        if error.kind() == ErrorKind::NotFound {
            VaultError::NotFound("vault entry".into())
        } else {
            VaultError::Backend(format!("local vault: {error}"))
        }
    }
}

pub(crate) fn sync_directory(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    File::open(path)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

pub(crate) fn check_identity(expected: &Metadata, opened: &File) -> io::Result<()> {
    let actual = opened.metadata()?;
    if expected.file_type() != actual.file_type() {
        return Err(io::Error::other("vault entry type changed"));
    }
    #[cfg(unix)]
    if (expected.dev(), expected.ino()) != (actual.dev(), actual.ino())
        || (actual.is_file() && actual.nlink() != 1)
    {
        return Err(io::Error::other("vault entry changed or is hard-linked"));
    }
    Ok(())
}

pub(crate) fn private_file(file: &File) -> io::Result<()> {
    #[cfg(unix)]
    if file.metadata()?.mode() & 0o7777 != 0o600 {
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    let _ = file;
    Ok(())
}

pub(crate) fn file_metadata(path: &Path) -> io::Result<Option<Metadata>> {
    let meta = match path.symlink_metadata() {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        result => result?,
    };
    if !meta.is_file() {
        return Err(io::Error::other("expected regular non-symlink vault file"));
    }
    #[cfg(unix)]
    if meta.nlink() != 1 {
        return Err(io::Error::other("refusing hard-linked vault file"));
    }
    Ok(Some(meta))
}

fn directory_metadata(path: &Path, create: bool) -> io::Result<Metadata> {
    let meta = match path.symlink_metadata() {
        Err(e) if create && e.kind() == ErrorKind::NotFound => {
            let builder = private_dir_builder();
            match builder.create(path) {
                Ok(()) => {
                    if let Some(parent) = path.parent() {
                        sync_directory(parent)?;
                    }
                }
                Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e),
            }
            path.symlink_metadata()?
        }
        result => result?,
    };
    if !meta.is_dir() {
        return Err(io::Error::other("expected non-symlink vault directory"));
    }
    Ok(meta)
}

fn private_directory(path: &Path, create: bool) -> io::Result<()> {
    let meta = directory_metadata(path, create)?;
    #[cfg(unix)]
    if meta.mode() & 0o7777 != 0o700 {
        let directory = File::open(path)?;
        check_identity(&meta, &directory)?;
        directory.set_permissions(fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(not(unix))]
    let _ = meta;
    Ok(())
}

fn resolve_root(root: &Path, create: bool) -> io::Result<PathBuf> {
    if root.as_os_str().is_empty()
        || root.components().any(|c| c == Component::ParentDir)
        || has_relative_prefix_or_root(root)
        || (root.is_absolute() && !is_allowed_local_disk_path(root))
    {
        return Err(io::Error::other("invalid vault root"));
    }
    let path: PathBuf = std::path::absolute(root)?.components().collect();
    if !is_allowed_local_disk_path(&path) {
        return Err(io::Error::other("invalid vault root"));
    }
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::other("expected dedicated vault directory"))?;
    for ancestor in parent.ancestors() {
        match ancestor.symlink_metadata() {
            Err(e) if create && e.kind() == ErrorKind::NotFound => continue,
            result => result?,
        };
        let mut resolved = strip_verbatim_disk(ancestor.canonicalize()?);
        if !resolved.is_dir() {
            return Err(io::Error::other("invalid vault ancestor"));
        }
        let suffix = path.strip_prefix(ancestor).map_err(io::Error::other)?;
        for component in suffix.components() {
            resolved.push(component);
            private_directory(&resolved, create)?;
        }
        return Ok(resolved);
    }
    Err(io::Error::other("missing vault ancestor"))
}

impl FsRoot {
    pub(crate) fn open(root: &Path, create: bool) -> Result<Self, VaultError> {
        let path = resolve_root(root, create)?;
        #[cfg(unix)]
        let directory = {
            let expected = directory_metadata(&path, false)?;
            let handle = File::open(&path)?;
            check_identity(&expected, &handle)?;
            Arc::new(handle)
        };
        let root = Self {
            path,
            #[cfg(unix)]
            directory,
        };
        match root.directory(Path::new(".tmp"), create) {
            Err(e) if !create && e.kind() == ErrorKind::NotFound => {}
            result => {
                result?;
            }
        }
        Ok(root)
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    #[cfg(unix)]
    fn open_lock_handle(&self) -> io::Result<File> {
        let expected = directory_metadata(&self.path, false)?;
        let handle = File::open(&self.path)?;
        check_identity(&expected, &handle)?;
        check_identity(&expected, &self.directory)?;
        Ok(handle)
    }

    pub(crate) fn lock_shared(&self) -> io::Result<VaultLock> {
        #[cfg(unix)]
        {
            let handle = self.open_lock_handle()?;
            loop {
                match handle.lock_shared() {
                    Err(e) if e.kind() == ErrorKind::Interrupted => {}
                    result => {
                        result?;
                        return Ok(handle);
                    }
                }
            }
        }
        #[cfg(not(unix))]
        {
            directory_metadata(&self.path, false)?;
            let file = open_lock_file(&self.path, false)?;
            if let Some(ref handle) = file {
                handle.lock_shared()?;
            }
            Ok(VaultLock { _file: file })
        }
    }

    pub(crate) fn lock_exclusive(&self) -> io::Result<VaultLock> {
        #[cfg(unix)]
        {
            let handle = self.open_lock_handle()?;
            loop {
                match handle.lock() {
                    Err(e) if e.kind() == ErrorKind::Interrupted => {}
                    result => {
                        result?;
                        return Ok(handle);
                    }
                }
            }
        }
        #[cfg(not(unix))]
        {
            directory_metadata(&self.path, false)?;
            let file = open_lock_file(&self.path, true)?
                .ok_or_else(|| io::Error::other("missing vault lock file"))?;
            file.lock()?;
            Ok(VaultLock { _file: Some(file) })
        }
    }

    pub(crate) fn directory(&self, rel: &Path, create: bool) -> io::Result<PathBuf> {
        let mut path = self.path.clone();
        #[cfg(unix)]
        {
            let current = directory_metadata(&path, false)?;
            check_identity(&current, &self.directory)?;
            if current.mode() & 0o7777 != 0o700 {
                self.directory
                    .set_permissions(fs::Permissions::from_mode(0o700))?;
            }
        }
        #[cfg(not(unix))]
        private_directory(&path, false)?;
        for component in rel.components() {
            let Component::Normal(name) = component else {
                return Err(io::Error::other("invalid vault path component"));
            };
            path.push(name);
            private_directory(&path, create)?;
        }
        Ok(path)
    }

    pub(crate) fn entry(&self, rel: &str, create: bool) -> io::Result<PathBuf> {
        let path = Path::new(rel);
        let parent = path
            .parent()
            .ok_or_else(|| io::Error::other("invalid vault path"))?;
        let file = path
            .file_name()
            .ok_or_else(|| io::Error::other("missing vault filename"))?;
        Ok(self.directory(parent, create)?.join(file))
    }
}
