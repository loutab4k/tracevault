mod config;

pub use config::BackendConfig;

use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use bytes::Bytes;
use opendal::layers::{ConcurrentLimitLayer, RetryLayer};
use opendal::{ErrorKind, Operator, services};
use tv_spec::{Blake3Digest, CaseId, KeyDomain, RevisionNumber};

use crate::local_fs::LocalFsVault;
use crate::store::{Entry, Store, VAULT_META_PATH, vault_meta_bytes};
use crate::{BackendHealth, RefKey, VaultError, VaultMeta, object_rel_path};

const DEFAULT_CONCURRENCY: usize = 8;

fn map_opendal_err(err: &opendal::Error, ctx: &str) -> VaultError {
    if err.kind() == ErrorKind::NotFound {
        VaultError::NotFound(ctx.to_owned())
    } else {
        VaultError::Backend(format!("{ctx}: {}", err.kind()))
    }
}

fn apply_resilience_layers(op: Operator, max_concurrency: usize) -> Operator {
    op.layer(RetryLayer::new().with_max_times(4))
        .layer(ConcurrentLimitLayer::new(max_concurrency.max(1)))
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
    if bytes.len() as u64 != len {
        return Err(VaultError::Backend(format!(
            "unexpected read length for {path}"
        )));
    }
    Ok(bytes)
}

#[derive(Clone)]
pub struct OpenDalVault {
    backend_id: String,
    scheme: &'static str,
    storage: Storage,
    fingerprint: Option<[u8; 32]>,
}

impl std::fmt::Debug for OpenDalVault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpenDalVault")
            .field("scheme", &self.scheme)
            .finish_non_exhaustive()
    }
}

#[derive(Clone)]
enum Storage {
    Operator(Operator),
    Local {
        vault: LocalFsVault,
        writer: Arc<OnceLock<Operator>>,
    },
}

fn fs_path(path: &Path) -> Result<&str, VaultError> {
    path.to_str()
        .filter(|value| !value.is_empty())
        .ok_or_else(|| VaultError::Backend("expected a nonempty UTF-8 vault path".into()))
}

fn fs_write_operator(root: &Path) -> Result<Operator, VaultError> {
    let builder = services::Fs::default()
        .root(fs_path(root)?)
        .atomic_write_dir(fs_path(&root.join(".tmp"))?);
    let op = Operator::new(builder)
        .map_err(|e| VaultError::Backend(format!("init fs backend: {}", e.kind())))?;
    Ok(apply_resilience_layers(op, DEFAULT_CONCURRENCY))
}

impl OpenDalVault {
    pub fn from_config(config: &BackendConfig) -> Result<Self, VaultError> {
        config.build()
    }

    pub fn memory(backend_id: impl Into<String>) -> Result<Self, VaultError> {
        Self::from_config(&BackendConfig::Memory {
            backend_id: backend_id.into(),
        })
    }

    pub fn fs(backend_id: impl Into<String>, root: PathBuf) -> Result<Self, VaultError> {
        fs_path(&root)?;
        let vault = LocalFsVault::open_or_create(root)?;
        let writer = OnceLock::from(fs_write_operator(vault.root())?);
        Ok(Self::local(backend_id.into(), vault, writer))
    }

    pub fn fs_existing(backend_id: impl Into<String>, root: &Path) -> Result<Self, VaultError> {
        fs_path(root)?;
        let vault = LocalFsVault::open_existing(root)?;
        Ok(Self::local(backend_id.into(), vault, OnceLock::new()))
    }

    fn local(backend_id: String, vault: LocalFsVault, writer: OnceLock<Operator>) -> Self {
        Self {
            storage: Storage::Local {
                vault: vault.with_backend_id(backend_id.clone()),
                writer: Arc::new(writer),
            },
            backend_id,
            scheme: "fs",
            fingerprint: None,
        }
    }

    fn write_operator(&self, path: &str) -> Result<&Operator, VaultError> {
        match &self.storage {
            Storage::Operator(op) => Ok(op),
            Storage::Local { vault, writer } => {
                vault.prepare_legacy_write(path)?;
                if let Some(op) = writer.get() {
                    return Ok(op);
                }
                let op = fs_write_operator(vault.root())?;
                Ok(writer.get_or_init(|| op))
            }
        }
    }

    async fn write_entry(
        &self,
        path: &str,
        data: Bytes,
        if_absent: bool,
    ) -> Result<bool, VaultError> {
        let op = self.write_operator(path)?;
        match op.write_with(path, data).if_not_exists(if_absent).await {
            Ok(_) => {
                if let Storage::Local { vault, .. } = &self.storage {
                    vault.sync_legacy_write(path)?;
                }
                Ok(true)
            }
            Err(e)
                if if_absent
                    && matches!(
                        e.kind(),
                        ErrorKind::ConditionNotMatch | ErrorKind::AlreadyExists
                    ) =>
            {
                Ok(false)
            }
            Err(e) => Err(map_opendal_err(&e, path)),
        }
    }

    pub async fn put_vault_meta_if_absent(&self, meta: &VaultMeta) -> Result<bool, VaultError> {
        if let Storage::Operator(op) = &self.storage
            && !op.info().capability().write_with_if_not_exists()
        {
            return Err(VaultError::Backend(format!(
                "{} does not support atomic metadata creation. Initialize the secondary vault before replication.",
                self.scheme
            )));
        }
        self.write_entry(VAULT_META_PATH, vault_meta_bytes(meta)?, true)
            .await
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

impl Store for OpenDalVault {
    fn id(&self) -> &str {
        &self.backend_id
    }

    fn fingerprint(&self) -> Option<[u8; 32]> {
        self.fingerprint
    }

    fn root_path(&self) -> Option<&Path> {
        match &self.storage {
            Storage::Local { vault, .. } => Some(vault.root()),
            Storage::Operator(_) => None,
        }
    }

    async fn read(&self, entry: Entry<'_>) -> Result<Bytes, VaultError> {
        match &self.storage {
            Storage::Local { vault, .. } => vault.read(entry).await,
            Storage::Operator(op) => read_bounded(op, &entry.path(), entry.limit()).await,
        }
    }

    async fn write(&self, entry: Entry<'_>, data: Bytes) -> Result<(), VaultError> {
        self.write_entry(&entry.path(), data, false)
            .await
            .map(|_| ())
    }

    async fn initialize_meta(&self, meta: &VaultMeta) -> Result<(), VaultError> {
        self.put_vault_meta_if_absent(meta).await.map(|_| ())
    }

    async fn head(
        &self,
        domain: KeyDomain,
        digest: &Blake3Digest,
    ) -> Result<Option<u64>, VaultError> {
        let op = match &self.storage {
            Storage::Local { vault, .. } => return vault.head(domain, digest).await,
            Storage::Operator(op) => op,
        };
        let path = object_rel_path(domain, digest);
        match op.stat(&path).await {
            Ok(meta) => Ok(Some(meta.content_length())),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            Err(e) => Err(map_opendal_err(&e, &path)),
        }
    }

    async fn refs(&self, case: Option<&CaseId>) -> Result<Vec<RefKey>, VaultError> {
        let op = match &self.storage {
            Storage::Local { vault, .. } => return vault.refs(case).await,
            Storage::Operator(op) => op,
        };
        let prefix = match case {
            Some(id) => format!("refs/{}/", id.as_str()),
            None => "refs/".to_owned(),
        };
        let entries = match op.list_with(&prefix).recursive(true).await {
            Ok(list) => list,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(map_opendal_err(&e, &prefix)),
        };
        Ok(entries
            .into_iter()
            .filter_map(|e| parse_ref_key_from_path(e.path()))
            .collect())
    }

    async fn health(&self) -> Result<BackendHealth, VaultError> {
        let status = match &self.storage {
            Storage::Local { vault, .. } => return vault.health().await,
            Storage::Operator(op) => op.exists(VAULT_META_PATH).await,
        };
        Ok(BackendHealth {
            backend_id: self.backend_id.clone(),
            scheme: self.scheme.to_owned(),
            reachable: status.is_ok(),
            detail: match status {
                Ok(true) => "vault.meta.json present".to_owned(),
                Ok(false) => "reachable (uninitialized)".to_owned(),
                Err(e) => format!("unreachable: {}", e.kind()),
            },
        })
    }
}
