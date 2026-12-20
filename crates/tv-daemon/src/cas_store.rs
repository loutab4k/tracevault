use std::fs::{self, File, Metadata};
use std::io::{ErrorKind, Read, Write};
use std::path::{Component, Path, PathBuf};

use bytes::Bytes;
use tempfile::NamedTempFile;
use tv_spec::{Blake3Digest, CaseId, KeyDomain, RevisionNumber};
use tv_vault::{RefKey, VaultMeta, object_rel_path, proof_rel_path, ref_rel_path};

use crate::DaemonError;

pub(crate) const META: &str = "vault.meta.json";
pub(crate) const MAX_META: usize = 1024 * 1024;

#[derive(Debug, Clone)]
pub struct OpaqueCasStore {
    root: PathBuf,
    pub(crate) max_object_bytes: usize,
}

pub(crate) fn resolve_config_path(path: &Path) -> Result<PathBuf, DaemonError> {
    if path.as_os_str().is_empty() || path.components().any(|part| part == Component::ParentDir) {
        return Err(DaemonError::Path);
    }
    let path: PathBuf = std::path::absolute(path)?.components().collect();
    for ancestor in path.ancestors() {
        let meta = match ancestor.symlink_metadata() {
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            result => result?,
        };
        if ancestor == path && meta.is_symlink() {
            return Err(DaemonError::Path);
        }
        let mut resolved = ancestor.canonicalize()?;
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
    let path = std::path::absolute(path)?;
    for ancestor in path.ancestors().skip(1) {
        let meta = match ancestor.symlink_metadata() {
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            result => result?,
        };
        if meta.is_symlink() {
            let parent = ancestor.parent().ok_or(DaemonError::Path)?.canonicalize()?;
            if parent.starts_with(primary) || secondary.is_some_and(|root| parent.starts_with(root))
            {
                return Err(DaemonError::Path);
            }
        }
    }
    Ok(())
}

pub(crate) fn check_dir(path: &Path, create: bool) -> Result<(), DaemonError> {
    let mut current = PathBuf::new();
    for component in path.components() {
        if component == Component::ParentDir {
            return Err(DaemonError::Path);
        }
        current.push(component);
        let meta = match fs::symlink_metadata(&current) {
            Err(e) if create && e.kind() == ErrorKind::NotFound => {
                let mut builder = fs::DirBuilder::new();
                #[cfg(unix)]
                std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
                if let Err(e) = builder.create(&current)
                    && e.kind() != ErrorKind::AlreadyExists
                {
                    return Err(e.into());
                }
                fs::symlink_metadata(&current)?
            }
            other => other?,
        };
        if !meta.is_dir() {
            return Err(DaemonError::Path);
        }
    }
    Ok(())
}

pub(crate) fn checked_file(
    path: &Path,
    create_dirs: bool,
) -> Result<Option<Metadata>, DaemonError> {
    let parent = path.parent().ok_or(DaemonError::Path)?;
    match check_dir(parent, create_dirs) {
        Err(DaemonError::Io(e)) if !create_dirs && e.kind() == ErrorKind::NotFound => {
            return Ok(None);
        }
        result => result?,
    }
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() => {
            #[cfg(unix)]
            if std::os::unix::fs::MetadataExt::nlink(&meta) > 1 {
                return Err(DaemonError::Path);
            }
            Ok(Some(meta))
        }
        Ok(_) => Err(DaemonError::Path),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

fn validate_meta(meta: &VaultMeta) -> Result<(), DaemonError> {
    let raw = meta.raw_recipient.trim();
    let sanitized = meta.sanitized_recipient.trim();
    if raw.is_empty()
        || sanitized.is_empty()
        || raw == sanitized
        || raw != meta.raw_recipient
        || sanitized != meta.sanitized_recipient
        || meta.format_version.trim().is_empty()
        || meta.hash_algorithm.trim().is_empty()
    {
        return Err(DaemonError::Invalid);
    }
    Ok(())
}

pub(crate) fn check_key_binding(meta: &VaultMeta, recipient: &str) -> Result<(), DaemonError> {
    if meta.sanitized_recipient != recipient || meta.raw_recipient == recipient {
        return Err(DaemonError::Conflict);
    }
    Ok(())
}

pub(crate) fn match_recipients(old: &VaultMeta, new: &VaultMeta) -> Result<(), DaemonError> {
    if old != new {
        return Err(DaemonError::Conflict);
    }
    Ok(())
}

fn check_size(size: u64, cap: usize) -> Result<(), DaemonError> {
    if size > cap as u64 {
        return Err(DaemonError::TooLarge);
    }
    Ok(())
}

impl OpaqueCasStore {
    pub fn new(root: impl AsRef<Path>, max_object_bytes: usize) -> Result<Self, DaemonError> {
        if root.as_ref().as_os_str().is_empty() {
            return Err(DaemonError::Invalid);
        }
        Self::from_resolved(resolve_config_path(root.as_ref())?, max_object_bytes)
    }

    pub(crate) fn from_resolved(
        root: PathBuf,
        max_object_bytes: usize,
    ) -> Result<Self, DaemonError> {
        if max_object_bytes == 0 {
            return Err(DaemonError::Invalid);
        }
        check_dir(&root, true)?;
        Ok(Self {
            root,
            max_object_bytes,
        })
    }

    pub(crate) fn root(&self) -> &Path {
        &self.root
    }

    fn read(&self, rel: &str, cap: usize) -> Result<Bytes, DaemonError> {
        let path = self.root.join(rel);
        let meta =
            checked_file(&path, false)?.ok_or_else(|| std::io::Error::from(ErrorKind::NotFound))?;
        check_size(meta.len(), cap)?;
        let file = File::open(&path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let opened = file.metadata()?;
            if opened.dev() != meta.dev() || opened.ino() != meta.ino() || opened.nlink() > 1 {
                return Err(DaemonError::Path);
            }
        }
        let mut bytes = Vec::new();
        file.take((cap as u64).saturating_add(1))
            .read_to_end(&mut bytes)?;
        check_size(bytes.len() as u64, cap)?;
        Ok(bytes.into())
    }

    pub(crate) async fn run<T: Send + 'static>(
        &self,
        job: impl FnOnce(&Self) -> Result<T, DaemonError> + Send + 'static,
    ) -> Result<T, DaemonError> {
        let store = self.clone();
        tokio::task::spawn_blocking(move || job(&store)).await?
    }

    fn stage(path: &Path, data: &[u8], cap: usize) -> Result<NamedTempFile, DaemonError> {
        check_size(data.len() as u64, cap)?;
        checked_file(path, true)?;
        let mut file = NamedTempFile::new_in(path.parent().ok_or(DaemonError::Path)?)?;
        file.write_all(data)?;
        file.as_file().sync_all()?;
        checked_file(path, false)?;
        Ok(file)
    }

    fn write(&self, rel: &str, data: &[u8]) -> Result<(), DaemonError> {
        if data.is_empty() {
            return Err(DaemonError::Invalid);
        }
        let path = self.root.join(rel);
        Self::stage(&path, data, self.max_object_bytes)?
            .persist(path)
            .map_err(|e| e.error)?;
        Ok(())
    }

    pub fn get_vault_meta(&self) -> Result<VaultMeta, DaemonError> {
        let meta = serde_json::from_slice(&self.read(META, MAX_META)?)?;
        validate_meta(&meta).map_err(|_| DaemonError::Conflict)?;
        Ok(meta)
    }

    pub fn put_vault_meta(&self, meta: &VaultMeta) -> Result<(), DaemonError> {
        validate_meta(meta)?;
        let path = self.root.join(META);
        let file = Self::stage(&path, &serde_json::to_vec(meta)?, MAX_META)?;
        match file.persist_noclobber(path) {
            Ok(_) => Ok(()),
            Err(e) if e.error.kind() == ErrorKind::AlreadyExists => {
                match_recipients(&self.get_vault_meta()?, meta)
            }
            Err(e) => Err(e.error.into()),
        }
    }

    pub fn put_object(
        &self,
        domain: KeyDomain,
        digest: &Blake3Digest,
        data: &[u8],
    ) -> Result<(), DaemonError> {
        self.write(&object_rel_path(domain, digest), data)
    }

    pub fn get_object(
        &self,
        domain: KeyDomain,
        digest: &Blake3Digest,
    ) -> Result<Bytes, DaemonError> {
        self.read(&object_rel_path(domain, digest), self.max_object_bytes)
    }

    pub fn head_object(
        &self,
        domain: KeyDomain,
        digest: &Blake3Digest,
    ) -> Result<Option<u64>, DaemonError> {
        let path = self.root.join(object_rel_path(domain, digest));
        let Some(meta) = checked_file(&path, false)? else {
            return Ok(None);
        };
        check_size(meta.len(), self.max_object_bytes)?;
        Ok(Some(meta.len()))
    }

    pub fn put_ref(
        &self,
        id: &CaseId,
        rev: RevisionNumber,
        data: &[u8],
    ) -> Result<(), DaemonError> {
        self.write(&ref_rel_path(id, rev), data)
    }

    pub fn get_ref(&self, id: &CaseId, rev: RevisionNumber) -> Result<Bytes, DaemonError> {
        self.read(&ref_rel_path(id, rev), self.max_object_bytes)
    }

    pub fn put_proof(
        &self,
        id: &CaseId,
        rev: RevisionNumber,
        data: &[u8],
    ) -> Result<(), DaemonError> {
        self.write(&proof_rel_path(id, rev), data)
    }

    pub fn get_proof(&self, id: &CaseId, rev: RevisionNumber) -> Result<Bytes, DaemonError> {
        self.read(&proof_rel_path(id, rev), self.max_object_bytes)
    }

    pub fn list_refs(&self) -> Result<Vec<RefKey>, DaemonError> {
        let dir = self.root.join("refs");
        match check_dir(&dir, false) {
            Err(DaemonError::Io(e)) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
            result => result?,
        }
        let mut refs = Vec::new();
        for entry in fs::read_dir(dir)? {
            let case = entry?;
            check_dir(&case.path(), false)?;
            let id = CaseId::parse(
                case.file_name()
                    .into_string()
                    .map_err(|_| DaemonError::Path)?,
            )?;
            for entry in fs::read_dir(case.path())? {
                let file = entry?;
                if checked_file(&file.path(), false)?.is_none() {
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
                let revision = RevisionNumber::new(number.parse().map_err(|_| DaemonError::Path)?)?;
                if number != revision.get().to_string() {
                    return Err(DaemonError::Path);
                }
                refs.push(RefKey {
                    case_id: id.clone(),
                    revision,
                });
            }
        }
        refs.sort_by(|a, b| (&a.case_id, a.revision).cmp(&(&b.case_id, b.revision)));
        Ok(refs)
    }
}
