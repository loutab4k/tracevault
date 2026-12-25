use std::fs::{self, File, Metadata};
use std::io::{self, ErrorKind, Read, Write};
use std::path::Path;

use bytes::Bytes;
use tempfile::NamedTempFile;
use tv_spec::{Blake3Digest, CaseId, KeyDomain, RevisionNumber};

use crate::fs_guard::{FsRoot, check_identity, file_metadata, open_regular_readonly};
#[cfg(unix)]
use crate::fs_guard::{private_file, sync_directory};
use crate::store::{
    Entry, MAX_CIPHERTEXT_BYTES, MAX_META_BYTES, Store, VAULT_META_PATH, parse_meta,
};
use crate::{BackendHealth, RefKey, VaultError, VaultMeta, object_rel_path, proof_rel_path};

#[cfg(windows)]
fn persist_file(
    mut staged: NamedTempFile,
    path: &Path,
    noclobber: bool,
) -> Result<File, tempfile::PersistError> {
    const MAX_ATTEMPTS: u32 = 12;
    let mut attempt = 0_u32;
    loop {
        let res = if noclobber {
            staged.persist_noclobber(path)
        } else {
            staged.persist(path)
        };
        match res {
            Ok(file) => return Ok(file),
            Err(err)
                if attempt + 1 < MAX_ATTEMPTS
                    && matches!(err.error.raw_os_error(), Some(5 | 32)) =>
            {
                attempt += 1;
                staged = err.file;
                std::thread::sleep(std::time::Duration::from_millis(u64::from(attempt) * 5));
            }
            Err(err) => return Err(err),
        }
    }
}

#[cfg(not(windows))]
fn persist_file(
    staged: NamedTempFile,
    path: &Path,
    noclobber: bool,
) -> Result<File, tempfile::PersistError> {
    if noclobber {
        staged.persist_noclobber(path)
    } else {
        staged.persist(path)
    }
}

/// A dedicated filesystem CAS. Its futures perform blocking filesystem I/O when polled.
#[derive(Debug, Clone)]
pub struct LocalFsVault {
    root: FsRoot,
    backend_id: String,
    noclobber: bool,
}

impl LocalFsVault {
    /// Tightens permissions on an existing root without creating any directories.
    pub fn open_existing(root: impl AsRef<Path>) -> Result<Self, VaultError> {
        Self::open(root.as_ref(), false)
    }

    pub fn open_or_create(root: impl AsRef<Path>) -> Result<Self, VaultError> {
        Self::open(root.as_ref(), true)
    }

    fn open(root: &Path, create: bool) -> Result<Self, VaultError> {
        Ok(Self {
            root: FsRoot::open(root, create)?,
            backend_id: "primary".into(),
            noclobber: false,
        })
    }

    #[must_use]
    pub fn root(&self) -> &Path {
        self.root.path()
    }

    #[must_use]
    pub fn with_backend_id(mut self, id: impl Into<String>) -> Self {
        self.backend_id = id.into();
        self
    }

    /// Makes objects and refs write-once. Metadata is always write-once, proofs stay replaceable.
    #[must_use]
    pub fn with_noclobber_writes(mut self, enabled: bool) -> Self {
        self.noclobber = enabled;
        self
    }

    /// Opens a verified private object file under the vault shared lock.
    pub fn open_object_file(
        &self,
        domain: KeyDomain,
        digest: &Blake3Digest,
    ) -> Result<(File, u64), VaultError> {
        let _lock = self.root.lock_shared()?;
        let (file, meta) = self.open_entry(&object_rel_path(domain, digest))?;
        Ok((file, meta.len()))
    }

    /// Opens a verified private proof file under the vault shared lock.
    pub fn open_proof_file(
        &self,
        id: &CaseId,
        rev: RevisionNumber,
    ) -> Result<(File, u64), VaultError> {
        let _lock = self.root.lock_shared()?;
        let (file, meta) = self.open_entry(&proof_rel_path(id, rev))?;
        Ok((file, meta.len()))
    }

    pub(crate) fn write_legacy_entry(
        &self,
        rel: &str,
        data: &[u8],
        if_absent: bool,
    ) -> Result<bool, VaultError> {
        let limit = if rel == VAULT_META_PATH {
            MAX_META_BYTES
        } else {
            MAX_CIPHERTEXT_BYTES
        };
        if data.is_empty() || data.len() as u64 > limit {
            return Err(VaultError::Backend("invalid vault entry size".into()));
        }
        let path = self.root.entry(rel, true)?;
        // Atomic rename replaces the directory entry without writing through an existing hard link.
        match path.symlink_metadata() {
            Ok(meta) if meta.is_file() => {}
            Ok(_) => return Err(VaultError::Backend("invalid filesystem vault entry".into())),
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(VaultError::from(e)),
        }
        let tmp = self.root.directory(Path::new(".tmp"), true)?;
        let mut staged = NamedTempFile::new_in(&tmp)?;
        self.root.directory(Path::new(".tmp"), false)?;
        #[cfg(unix)]
        private_file(staged.as_file())?;
        staged.write_all(data)?;
        staged.as_file().sync_all()?;

        let installed = {
            let _lock = self.root.lock_exclusive()?;
            self.root.directory(Path::new(".tmp"), false)?;
            let temp_meta = file_metadata(staged.path())?
                .ok_or_else(|| VaultError::Backend("missing staged file".into()))?;
            check_identity(&temp_meta, staged.as_file())?;
            self.root.entry(rel, false)?;
            match path.symlink_metadata() {
                Ok(meta) if meta.is_file() => {}
                Ok(_) => return Err(VaultError::Backend("invalid filesystem vault entry".into())),
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(e) => return Err(VaultError::from(e)),
            }
            persist_file(staged, &path, if_absent)
        };
        match installed {
            Ok(_) => {
                self.sync_parent(rel)?;
                Ok(true)
            }
            Err(e) if if_absent && e.error.kind() == ErrorKind::AlreadyExists => Ok(false),
            Err(e) => Err(VaultError::from(e.error)),
        }
    }

    fn open_entry(&self, rel: &str) -> io::Result<(File, Metadata)> {
        let path = self.root.entry(rel, false)?;
        let meta = file_metadata(&path)?.ok_or(ErrorKind::NotFound)?;
        let file = open_regular_readonly(&path)?;
        check_identity(&meta, &file)?;
        let current = file_metadata(&self.root.entry(rel, false)?)?.ok_or(ErrorKind::NotFound)?;
        check_identity(&current, &file)?;
        #[cfg(unix)]
        private_file(&file)?;
        Ok((file, current))
    }

    fn sync_parent(&self, rel: &str) -> Result<(), VaultError> {
        let path = self.root.entry(rel, false)?;
        let parent = path
            .parent()
            .ok_or_else(|| VaultError::Backend("missing vault parent".into()))?;
        #[cfg(unix)]
        sync_directory(parent)?;
        #[cfg(not(unix))]
        let _ = parent;
        Ok(())
    }

    fn read_entry(&self, entry: Entry<'_>) -> io::Result<Bytes> {
        let _lock = self.root.lock_shared()?;
        let (file, meta) = self.open_entry(&entry.path())?;
        if meta.len() > entry.limit() {
            return Err(io::Error::other("vault entry exceeds read cap"));
        }
        let len = usize::try_from(meta.len()).map_err(io::Error::other)?;
        let mut bytes = Vec::with_capacity(len);
        (&file).take(meta.len() + 1).read_to_end(&mut bytes)?;
        check_identity(&meta, &file)?;
        if bytes.len() != len {
            return Err(io::Error::other("vault entry changed during read"));
        }
        Ok(bytes.into())
    }

    fn head_entry(&self, path: &str) -> Result<Option<u64>, VaultError> {
        let _lock = self.root.lock_shared()?;
        match self.root.entry(path, false) {
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            result => Ok(file_metadata(&result?)?.map(|meta| meta.len())),
        }
    }

    fn matches_bytes(&self, rel: &str, data: &[u8]) -> io::Result<bool> {
        let _lock = self.root.lock_shared()?;
        let (mut file, meta) = self.open_entry(rel)?;
        if meta.len() != data.len() as u64 {
            return Ok(false);
        }
        let mut buffer = [0; 16 * 1024];
        for chunk in data.chunks(buffer.len()) {
            let buf = &mut buffer[..chunk.len()];
            file.read_exact(buf)?;
            if buf != chunk {
                return Ok(false);
            }
        }
        check_identity(&meta, &file)?;
        Ok(file.metadata()?.len() == meta.len())
    }

    fn check_existing(&self, entry: Entry<'_>, data: &[u8]) -> Result<(), VaultError> {
        let rel = entry.path();
        let same = if matches!(entry, Entry::Meta) {
            parse_meta(&self.read_entry(entry)?)? == parse_meta(data)?
        } else {
            self.matches_bytes(&rel, data)?
        };
        if !same {
            return Err(VaultError::Conflict(format!(
                "{rel} already contains different data"
            )));
        }
        self.sync_parent(&rel)
    }

    fn persist(&self, entry: Entry<'_>, data: &[u8]) -> Result<(), VaultError> {
        if data.is_empty() || data.len() as u64 > entry.limit() {
            return Err(VaultError::Backend("invalid vault entry size".into()));
        }
        if matches!(entry, Entry::Meta) {
            let meta: VaultMeta = parse_meta(data)?;
            meta.validate()?;
        }
        let rel = entry.path();
        let path = self.root.entry(&rel, true)?;
        let exists = {
            let _lock = self.root.lock_shared()?;
            file_metadata(&path)?.is_some()
        };
        let tmp = self.root.directory(Path::new(".tmp"), true)?;
        let immutable = self.noclobber && matches!(entry, Entry::Object(..) | Entry::Ref(..));
        if exists && immutable {
            return self.check_existing(entry, data);
        }
        let mut staged = NamedTempFile::new_in(&tmp)?;
        self.root.directory(Path::new(".tmp"), false)?;
        #[cfg(unix)]
        private_file(staged.as_file())?;
        staged.write_all(data)?;
        staged.as_file().sync_all()?;

        let installed = {
            let _lock = self.root.lock_exclusive()?;
            self.root.directory(Path::new(".tmp"), false)?;
            let temp_meta = file_metadata(staged.path())?
                .ok_or_else(|| VaultError::Backend("missing staged file".into()))?;
            check_identity(&temp_meta, staged.as_file())?;
            self.root.entry(&rel, false)?;
            file_metadata(&path)?;
            persist_file(staged, &path, matches!(entry, Entry::Meta) || immutable)
        };
        match installed {
            Ok(_) => self.sync_parent(&rel),
            Err(e) if e.error.kind() == ErrorKind::AlreadyExists => {
                self.check_existing(entry, data)
            }
            Err(e) => Err(VaultError::from(e.error)),
        }
    }

    fn list_case(&self, id: &CaseId, refs: &mut Vec<RefKey>) -> io::Result<()> {
        let _lock = self.root.lock_shared()?;
        let case_dir = Path::new("refs").join(id.as_str());
        let dir = self.root.directory(&case_dir, false)?;
        for entry in fs::read_dir(dir)? {
            let file = entry?;
            if file_metadata(&file.path())?.is_none() {
                continue;
            }
            let name = file.file_name();
            let Some(number) = name
                .to_str()
                .and_then(|s| s.strip_prefix("rev-"))
                .and_then(|s| s.strip_suffix(".json.age"))
            else {
                continue;
            };
            let revision = RevisionNumber::new(number.parse().map_err(io::Error::other)?)
                .map_err(io::Error::other)?;
            if number != revision.get().to_string() {
                return Err(io::Error::other("non-canonical revision filename"));
            }
            refs.push(RefKey {
                case_id: id.clone(),
                revision,
            });
        }
        Ok(())
    }

    fn list(&self, case: Option<&CaseId>) -> io::Result<Vec<RefKey>> {
        let mut refs = Vec::new();
        if let Some(id) = case {
            self.list_case(id, &mut refs)?;
        } else {
            let dir = self.root.directory(Path::new("refs"), false)?;
            for entry in fs::read_dir(dir)? {
                let file = entry?;
                if !file.file_type()?.is_dir() {
                    return Err(io::Error::other("invalid case directory"));
                }
                let name = file
                    .file_name()
                    .into_string()
                    .map_err(|_| io::Error::other("invalid case directory"))?;
                let id =
                    CaseId::parse(name).map_err(|_| io::Error::other("invalid case identifier"))?;
                self.list_case(&id, &mut refs)?;
            }
        }
        Ok(refs)
    }

    fn local_health(&self) -> Result<BackendHealth, VaultError> {
        let _lock = self.root.lock_shared()?;
        let path = self.root.entry(VAULT_META_PATH, false)?;
        let present = file_metadata(&path)?.is_some();
        Ok(if present {
            BackendHealth::ready(self.backend_id.clone(), "fs", "vault.meta.json present")
        } else {
            BackendHealth::uninitialized(self.backend_id.clone(), "fs", "reachable (uninitialized)")
        })
    }
}

impl Store for LocalFsVault {
    fn id(&self) -> &str {
        &self.backend_id
    }

    fn root_path(&self) -> Option<&Path> {
        Some(self.root())
    }

    fn read(&self, entry: Entry<'_>) -> impl Future<Output = Result<Bytes, VaultError>> + Send {
        std::future::ready(self.read_entry(entry).map_err(VaultError::from))
    }

    fn write(
        &self,
        entry: Entry<'_>,
        data: Bytes,
    ) -> impl Future<Output = Result<(), VaultError>> + Send {
        std::future::ready(self.persist(entry, &data))
    }

    fn head(
        &self,
        domain: KeyDomain,
        digest: &Blake3Digest,
    ) -> impl Future<Output = Result<Option<u64>, VaultError>> + Send {
        std::future::ready(self.head_entry(&object_rel_path(domain, digest)))
    }

    fn refs(
        &self,
        case: Option<&CaseId>,
    ) -> impl Future<Output = Result<Vec<RefKey>, VaultError>> + Send {
        std::future::ready(match self.list(case) {
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(Vec::new()),
            result => result.map_err(VaultError::from),
        })
    }

    fn health(&self) -> impl Future<Output = Result<BackendHealth, VaultError>> + Send {
        std::future::ready(self.local_health())
    }
}
