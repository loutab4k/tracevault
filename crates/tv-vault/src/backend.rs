use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use bytes::Bytes;
use opendal::layers::{ConcurrentLimitLayer, RetryLayer, TimeoutLayer};
use opendal::{ErrorKind, Operator, services};
use secrecy::{ExposeSecret, SecretString};
use tv_spec::{Blake3Digest, CaseId, KeyDomain, RevisionNumber};

use crate::cas::{object_rel_path, proof_rel_path, ref_rel_path};
use crate::{
    BackendHealth, BoxFuture, RefKey, SanitizedVaultReader, VaultBackend, VaultError, VaultMeta,
};

const VAULT_META_PATH: &str = "vault.meta.json";
const DEFAULT_CONCURRENCY: usize = 8;
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_CIPHERTEXT_BYTES: u64 = 256 * 1024 * 1024;
const MAX_META_BYTES: u64 = 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackendConfig {
    Memory {
        backend_id: String,
    },
    Fs {
        backend_id: String,
        root: PathBuf,
    },
    S3 {
        backend_id: String,
        bucket: String,
        region: String,
        endpoint: Option<String>,
        root: Option<String>,
    },
    WebDav {
        backend_id: String,
        endpoint: String,
        root: Option<String>,
    },
    GDrive {
        backend_id: String,
        root: String,
        access_token_env: String,
    },
}

impl BackendConfig {
    #[must_use]
    pub fn backend_id(&self) -> &str {
        match self {
            Self::Memory { backend_id }
            | Self::Fs { backend_id, .. }
            | Self::S3 { backend_id, .. }
            | Self::WebDav { backend_id, .. }
            | Self::GDrive { backend_id, .. } => backend_id,
        }
    }

    #[must_use]
    pub const fn scheme(&self) -> &'static str {
        match self {
            Self::Memory { .. } => "memory",
            Self::Fs { .. } => "fs",
            Self::S3 { .. } => "s3",
            Self::WebDav { .. } => "webdav",
            Self::GDrive { .. } => "gdrive",
        }
    }
}

fn map_opendal_err(err: &opendal::Error, ctx: &str) -> VaultError {
    if err.kind() == ErrorKind::NotFound {
        VaultError::NotFound(ctx.to_owned())
    } else {
        VaultError::Backend(format!("{ctx}: {}", err.kind()))
    }
}

fn vault_meta_bytes(meta: &VaultMeta) -> Result<Bytes, VaultError> {
    let mut bytes = serde_json::to_vec_pretty(meta)
        .map_err(|e| VaultError::Backend(format!("serialize vault meta: {e}")))?;
    bytes.push(b'\n');
    Ok(Bytes::from(bytes))
}

fn apply_resilience_layers(op: Operator, max_concurrency: usize) -> Operator {
    op.layer(RetryLayer::new().with_max_times(4))
        .layer(ConcurrentLimitLayer::new(max_concurrency.max(1)))
        .layer(TimeoutLayer::new().with_timeout(DEFAULT_TIMEOUT))
}

async fn read_bounded(op: &Operator, path: &str, max_bytes: u64) -> Result<Bytes, VaultError> {
    let meta = op.stat(path).await.map_err(|e| map_opendal_err(&e, path))?;
    let len = meta.content_length();
    if len > max_bytes {
        return Err(VaultError::Backend(format!(
            "{path} exceeded {max_bytes} byte read cap"
        )));
    }
    if len == 0 {
        return Ok(Bytes::new());
    }
    let buf = op
        .read_with(path)
        .range(0..len)
        .await
        .map_err(|e| map_opendal_err(&e, path))?;
    let bytes = buf.to_bytes();
    if (bytes.len() as u64) > max_bytes {
        return Err(VaultError::Backend(format!(
            "{path} exceeded {max_bytes} byte read cap"
        )));
    }
    Ok(bytes)
}

#[derive(Debug, Clone)]
pub struct OpenDalVault {
    backend_id: String,
    scheme: String,
    op: Operator,
    deferred_fs_root: Option<PathBuf>,
}

fn fs_path(path: &Path) -> Result<&str, VaultError> {
    path.to_str()
        .filter(|value| !value.is_empty())
        .ok_or_else(|| VaultError::Backend("expected a nonempty UTF-8 vault path".into()))
}

fn private_directory(path: &Path, recursive: bool) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(recursive);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    if let Err(e) = builder.create(path)
        && e.kind() != io::ErrorKind::AlreadyExists
    {
        return Err(e);
    }
    let metadata = path.symlink_metadata()?;
    if !metadata.is_dir() {
        return Err(io::Error::other(
            "refusing symlink or non-directory vault path",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if metadata.mode() & 0o7777 != 0o700 {
            let directory = fs::File::open(path)?;
            let opened = directory.metadata()?;
            if (opened.dev(), opened.ino()) != (metadata.dev(), metadata.ino()) {
                return Err(io::Error::other("vault directory changed"));
            }
            directory.set_permissions(fs::Permissions::from_mode(0o700))?;
        }
    }
    Ok(())
}

fn check_staging(root: &Path) -> io::Result<()> {
    if !root.symlink_metadata()?.is_dir() {
        return Err(io::Error::other("vault directory changed"));
    }
    let dir = root.join(".tmp").symlink_metadata()?;
    if !dir.is_dir() {
        return Err(io::Error::other("vault staging directory changed"));
    }
    #[cfg(unix)]
    if std::os::unix::fs::MetadataExt::mode(&dir) & 0o7777 != 0o700 {
        return Err(io::Error::other("expected private vault staging directory"));
    }
    Ok(())
}

fn fs_write_operator(root: &Path) -> Result<Operator, VaultError> {
    let root_str = fs_path(root)?;
    match root.symlink_metadata() {
        Ok(meta) if !meta.is_dir() => {
            return Err(VaultError::Backend(
                "refusing symlink or non-directory fs vault root".into(),
            ));
        }
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            private_directory(root, true)
                .map_err(|e| VaultError::Backend(format!("create fs vault root: {e}")))?;
        }
        Err(e) => return Err(VaultError::Backend(format!("stat fs vault root: {e}"))),
    }
    let staging = root.join(".tmp");
    private_directory(&staging, false)
        .map_err(|e| VaultError::Backend(format!("prepare fs vault staging directory: {e}")))?;
    let builder = services::Fs::default()
        .root(root_str)
        .atomic_write_dir(fs_path(&staging)?);
    Operator::new(builder)
        .map_err(|e| VaultError::Backend(format!("init fs backend: {}", e.kind())))
}

impl OpenDalVault {
    pub fn from_config(config: &BackendConfig) -> Result<Self, VaultError> {
        let (op, concurrency) = match config {
            BackendConfig::Memory { .. } => {
                let op = Operator::new(services::Memory::default()).map_err(|e| {
                    VaultError::Backend(format!("init memory backend: {}", e.kind()))
                })?;
                (op, DEFAULT_CONCURRENCY)
            }
            BackendConfig::Fs { root, .. } => (fs_write_operator(root)?, DEFAULT_CONCURRENCY),
            BackendConfig::S3 {
                bucket,
                region,
                endpoint,
                root,
                ..
            } => {
                let mut builder = services::S3::default().bucket(bucket).region(region);
                if let Some(ep) = endpoint {
                    builder = builder.endpoint(ep);
                }
                if let Some(r) = root {
                    builder = builder.root(r);
                }
                let op = Operator::new(builder)
                    .map_err(|e| VaultError::Backend(format!("init s3 backend: {}", e.kind())))?;
                (op, DEFAULT_CONCURRENCY)
            }
            BackendConfig::WebDav { endpoint, root, .. } => {
                let mut builder = services::Webdav::default().endpoint(endpoint);
                if let Some(r) = root {
                    builder = builder.root(r);
                }
                let op = Operator::new(builder).map_err(|e| {
                    VaultError::Backend(format!("init webdav backend: {}", e.kind()))
                })?;
                (op, 4)
            }
            BackendConfig::GDrive {
                root,
                access_token_env,
                ..
            } => {
                let raw_tok = std::env::var(access_token_env).map_err(|_| {
                    VaultError::Backend(format!(
                        "missing Google Drive token env var {access_token_env}"
                    ))
                })?;
                let token = SecretString::from(raw_tok);
                let builder = services::Gdrive::default()
                    .root(root)
                    .access_token(token.expose_secret());
                let op = Operator::new(builder).map_err(|e| {
                    VaultError::Backend(format!("init gdrive backend: {}", e.kind()))
                })?;
                (op, 2)
            }
        };

        Ok(Self {
            backend_id: config.backend_id().to_owned(),
            scheme: config.scheme().to_owned(),
            op: apply_resilience_layers(op, concurrency),
            deferred_fs_root: None,
        })
    }

    pub fn memory(backend_id: impl Into<String>) -> Result<Self, VaultError> {
        Self::from_config(&BackendConfig::Memory {
            backend_id: backend_id.into(),
        })
    }

    pub fn fs(backend_id: impl Into<String>, root: PathBuf) -> Result<Self, VaultError> {
        Self::from_config(&BackendConfig::Fs {
            backend_id: backend_id.into(),
            root,
        })
    }

    pub fn fs_existing(backend_id: impl Into<String>, root: &Path) -> Result<Self, VaultError> {
        let meta = std::fs::symlink_metadata(root).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                VaultError::NotFound(format!("fs vault root missing: {}", root.display()))
            } else {
                VaultError::Backend(format!("stat fs vault root: {e}"))
            }
        })?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(VaultError::Backend(format!(
                "refusing symlink or non-directory fs vault root: {}",
                root.display()
            )));
        }
        let root = root
            .canonicalize()
            .map_err(|e| VaultError::Backend(format!("resolve fs vault root: {e}")))?;
        let builder = services::Fs::default().root(fs_path(&root)?);
        let op = Operator::new(builder)
            .map_err(|e| VaultError::Backend(format!("init fs backend: {}", e.kind())))?;
        Ok(Self {
            backend_id: backend_id.into(),
            scheme: "fs".to_owned(),
            op: apply_resilience_layers(op, DEFAULT_CONCURRENCY),
            deferred_fs_root: Some(root),
        })
    }

    fn write_operator(&self) -> Result<Operator, VaultError> {
        if let Some(root) = &self.deferred_fs_root {
            return Ok(apply_resilience_layers(
                fs_write_operator(root)?,
                DEFAULT_CONCURRENCY,
            ));
        }
        if self.scheme == "fs" {
            let root = self.op.info().root();
            check_staging(Path::new(&root).components().as_path()).map_err(|e| {
                VaultError::Backend(format!("check fs vault staging directory: {e}"))
            })?;
        }
        Ok(self.op.clone())
    }

    async fn write(&self, path: &str, data: Bytes) -> Result<(), VaultError> {
        self.write_operator()?
            .write(path, data)
            .await
            .map(|_| ())
            .map_err(|e| map_opendal_err(&e, path))
    }

    pub async fn put_vault_meta_if_absent(&self, meta: &VaultMeta) -> Result<bool, VaultError> {
        let bytes = vault_meta_bytes(meta)?;
        match self
            .write_operator()?
            .write_with(VAULT_META_PATH, bytes)
            .if_not_exists(true)
            .await
        {
            Ok(_) => Ok(true),
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::ConditionNotMatch | ErrorKind::AlreadyExists
                ) =>
            {
                Ok(false)
            }
            Err(e) => Err(map_opendal_err(&e, VAULT_META_PATH)),
        }
    }
}

fn parse_ref_key_from_path(path: &str) -> Option<RefKey> {
    let trimmed = path.strip_prefix("refs/")?;
    let mut parts = trimmed.split('/');
    let case_str = parts.next()?;
    let rev_file = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let rev_num = rev_file
        .strip_prefix("rev-")?
        .strip_suffix(".json.age")?
        .parse::<u32>()
        .ok()?;
    Some(RefKey {
        case_id: CaseId::parse(case_str).ok()?,
        revision: RevisionNumber::new(rev_num).ok()?,
    })
}

impl SanitizedVaultReader for OpenDalVault {
    fn backend_id(&self) -> &str {
        &self.backend_id
    }

    fn get_sanitized_object<'a>(
        &'a self,
        digest: &'a Blake3Digest,
    ) -> BoxFuture<'a, Result<Bytes, VaultError>> {
        Box::pin(async move {
            let path = object_rel_path(KeyDomain::Sanitized, digest);
            read_bounded(&self.op, &path, MAX_CIPHERTEXT_BYTES).await
        })
    }

    fn head_sanitized_object<'a>(
        &'a self,
        digest: &'a Blake3Digest,
    ) -> BoxFuture<'a, Result<Option<u64>, VaultError>> {
        Box::pin(async move {
            let path = object_rel_path(KeyDomain::Sanitized, digest);
            match self.op.stat(&path).await {
                Ok(meta) => Ok(Some(meta.content_length())),
                Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
                Err(e) => Err(map_opendal_err(&e, &path)),
            }
        })
    }

    fn get_ref<'a>(
        &'a self,
        case_id: &'a CaseId,
        revision: RevisionNumber,
    ) -> BoxFuture<'a, Result<Bytes, VaultError>> {
        Box::pin(async move {
            let path = ref_rel_path(case_id, revision);
            read_bounded(&self.op, &path, MAX_CIPHERTEXT_BYTES).await
        })
    }

    fn list_refs<'a>(
        &'a self,
        case_id: Option<&'a CaseId>,
    ) -> BoxFuture<'a, Result<Vec<RefKey>, VaultError>> {
        Box::pin(async move {
            let prefix = match case_id {
                Some(id) => format!("refs/{}/", id.as_str()),
                None => "refs/".to_owned(),
            };
            let entries = match self.op.list_with(&prefix).recursive(true).await {
                Ok(list) => list,
                Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
                Err(e) => return Err(map_opendal_err(&e, &prefix)),
            };
            let mut refs: Vec<RefKey> = entries
                .into_iter()
                .filter_map(|e| parse_ref_key_from_path(e.path()))
                .collect();
            refs.sort_by(|a, b| {
                a.case_id
                    .as_str()
                    .cmp(b.case_id.as_str())
                    .then_with(|| a.revision.get().cmp(&b.revision.get()))
            });
            Ok(refs)
        })
    }

    fn get_vault_meta(&self) -> BoxFuture<'_, Result<VaultMeta, VaultError>> {
        Box::pin(async move {
            let bytes = read_bounded(&self.op, VAULT_META_PATH, MAX_META_BYTES).await?;
            serde_json::from_slice(&bytes)
                .map_err(|e| VaultError::Backend(format!("parse vault meta failed: {e}")))
        })
    }

    fn health_check(&self) -> BoxFuture<'_, Result<BackendHealth, VaultError>> {
        Box::pin(async move {
            match self.op.exists(VAULT_META_PATH).await {
                Ok(has_meta) => Ok(BackendHealth {
                    backend_id: self.backend_id.clone(),
                    scheme: self.scheme.clone(),
                    reachable: true,
                    detail: if has_meta {
                        "vault.meta.json present".to_owned()
                    } else {
                        "reachable (uninitialized)".to_owned()
                    },
                }),
                Err(e) => Ok(BackendHealth {
                    backend_id: self.backend_id.clone(),
                    scheme: self.scheme.clone(),
                    reachable: false,
                    detail: format!("unreachable: {}", e.kind()),
                }),
            }
        })
    }
}

impl VaultBackend for OpenDalVault {
    fn put_vault_meta<'a>(&'a self, meta: &'a VaultMeta) -> BoxFuture<'a, Result<(), VaultError>> {
        Box::pin(async move { self.write(VAULT_META_PATH, vault_meta_bytes(meta)?).await })
    }

    fn put_object<'a>(
        &'a self,
        domain: KeyDomain,
        digest: &'a Blake3Digest,
        ciphertext: Bytes,
    ) -> BoxFuture<'a, Result<(), VaultError>> {
        Box::pin(async move {
            self.write(&object_rel_path(domain, digest), ciphertext)
                .await
        })
    }

    fn get_object<'a>(
        &'a self,
        domain: KeyDomain,
        digest: &'a Blake3Digest,
    ) -> BoxFuture<'a, Result<Bytes, VaultError>> {
        Box::pin(async move {
            let path = object_rel_path(domain, digest);
            read_bounded(&self.op, &path, MAX_CIPHERTEXT_BYTES).await
        })
    }

    fn head_object<'a>(
        &'a self,
        domain: KeyDomain,
        digest: &'a Blake3Digest,
    ) -> BoxFuture<'a, Result<Option<u64>, VaultError>> {
        Box::pin(async move {
            let path = object_rel_path(domain, digest);
            match self.op.stat(&path).await {
                Ok(meta) => Ok(Some(meta.content_length())),
                Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
                Err(e) => Err(map_opendal_err(&e, &path)),
            }
        })
    }

    fn put_ref<'a>(
        &'a self,
        case_id: &'a CaseId,
        revision: RevisionNumber,
        ciphertext: Bytes,
    ) -> BoxFuture<'a, Result<(), VaultError>> {
        Box::pin(async move {
            self.write(&ref_rel_path(case_id, revision), ciphertext)
                .await
        })
    }

    fn put_proof<'a>(
        &'a self,
        case_id: &'a CaseId,
        revision: RevisionNumber,
        proof_json: Bytes,
    ) -> BoxFuture<'a, Result<(), VaultError>> {
        Box::pin(async move {
            self.write(&proof_rel_path(case_id, revision), proof_json)
                .await
        })
    }
}
