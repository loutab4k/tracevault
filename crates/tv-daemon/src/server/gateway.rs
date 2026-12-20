use std::path::{Path, PathBuf};
use std::sync::Arc;

use bytes::Bytes;
use tv_gateway::{AgentReadGateway, GatewayDeps};
use tv_index::{DEFAULT_CACHE_MAX_BYTES, SecureCache, SqliteIndex};
use tv_spec::{Blake3Digest, CaseId, KeyDomain, RevisionNumber};
use tv_vault::{
    AgeSanitizedKeyRing, BackendHealth, BoxFuture, RefKey, SanitizedKeyRing, SanitizedVaultReader,
    VaultError, VaultMeta,
};

use crate::{
    DaemonError, OpaqueCasStore,
    cas_store::{META, check_dir, checked_file},
    replicator::PRIMARY,
};

pub(super) type Gateway = AgentReadGateway<SqliteIndex, GatewayVault, SharedKeys>;

pub(super) fn open(
    store: &OpaqueCasStore,
    keys: Arc<AgeSanitizedKeyRing>,
    index: &Path,
    cache: PathBuf,
) -> Result<Arc<Gateway>, DaemonError> {
    let deps = GatewayDeps {
        index: SqliteIndex::open_readonly(index)?,
        vault: GatewayVault(store.clone()),
        key_ring: SharedKeys(keys),
    };
    check_dir(&cache, true)?;
    let cache = SecureCache::new(cache, DEFAULT_CACHE_MAX_BYTES)?;
    Ok(Arc::new(AgentReadGateway::new(deps, cache)))
}

#[derive(Debug)]
pub(super) struct SharedKeys(Arc<AgeSanitizedKeyRing>);

impl SanitizedKeyRing for SharedKeys {
    fn encrypt_sanitized(&self, plaintext: &[u8]) -> Result<Bytes, VaultError> {
        self.0.encrypt_sanitized(plaintext)
    }

    fn decrypt_sanitized(&self, ciphertext: &[u8]) -> Result<Bytes, VaultError> {
        self.0.decrypt_sanitized(ciphertext)
    }
}

#[derive(Debug)]
pub(super) struct GatewayVault(OpaqueCasStore);

impl GatewayVault {
    fn read<T: Send + 'static>(
        &self,
        job: impl FnOnce(&OpaqueCasStore) -> Result<T, DaemonError> + Send + 'static,
    ) -> BoxFuture<'_, Result<T, VaultError>> {
        Box::pin(async move {
            self.0.run(job).await.map_err(|error| match error {
                DaemonError::Io(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    VaultError::NotFound("vault entry".into())
                }
                other => VaultError::Backend(other.to_string()),
            })
        })
    }
}

impl SanitizedVaultReader for GatewayVault {
    fn backend_id(&self) -> &'static str {
        PRIMARY
    }

    fn get_sanitized_object<'a>(
        &'a self,
        digest: &'a Blake3Digest,
    ) -> BoxFuture<'a, Result<Bytes, VaultError>> {
        let digest = digest.clone();
        self.read(move |store| store.get_object(KeyDomain::Sanitized, &digest))
    }

    fn head_sanitized_object<'a>(
        &'a self,
        digest: &'a Blake3Digest,
    ) -> BoxFuture<'a, Result<Option<u64>, VaultError>> {
        let digest = digest.clone();
        self.read(move |store| store.head_object(KeyDomain::Sanitized, &digest))
    }

    fn get_ref<'a>(
        &'a self,
        case_id: &'a CaseId,
        revision: RevisionNumber,
    ) -> BoxFuture<'a, Result<Bytes, VaultError>> {
        let id = case_id.clone();
        self.read(move |store| store.get_ref(&id, revision))
    }

    fn list_refs<'a>(
        &'a self,
        case_id: Option<&'a CaseId>,
    ) -> BoxFuture<'a, Result<Vec<RefKey>, VaultError>> {
        let id = case_id.cloned();
        self.read(move |store| {
            let mut refs = store.list_refs()?;
            if let Some(id) = id {
                refs.retain(|entry| entry.case_id == id);
            }
            Ok(refs)
        })
    }

    fn get_vault_meta(&self) -> BoxFuture<'_, Result<VaultMeta, VaultError>> {
        self.read(OpaqueCasStore::get_vault_meta)
    }

    fn health_check(&self) -> BoxFuture<'_, Result<BackendHealth, VaultError>> {
        self.read(|store| {
            check_dir(store.root(), false)?;
            let exists = checked_file(&store.root().join(META), false)?.is_some();
            Ok(BackendHealth {
                backend_id: PRIMARY.into(),
                scheme: "fs".into(),
                reachable: true,
                detail: if exists {
                    "vault.meta.json present"
                } else {
                    "reachable (uninitialized)"
                }
                .into(),
            })
        })
    }
}
