use std::path::Path;

use bytes::Bytes;
use tv_spec::{Blake3Digest, CaseId, KeyDomain, RevisionNumber};

use crate::{
    BackendHealth, BoxFuture, RefKey, SanitizedVaultReader, VaultBackend, VaultError, VaultMeta,
    object_rel_path, proof_rel_path, ref_rel_path,
};

pub(crate) const VAULT_META_PATH: &str = "vault.meta.json";
pub(crate) const MAX_CIPHERTEXT_BYTES: u64 = 256 * 1024 * 1024;
pub(crate) const MAX_META_BYTES: u64 = 1024 * 1024;

#[derive(Clone, Copy)]
pub(crate) enum Entry<'a> {
    Meta,
    Object(KeyDomain, &'a Blake3Digest),
    Ref(&'a CaseId, RevisionNumber),
    Proof(&'a CaseId, RevisionNumber),
}

impl Entry<'_> {
    pub(crate) fn path(self) -> String {
        match self {
            Self::Meta => VAULT_META_PATH.to_owned(),
            Self::Object(domain, digest) => object_rel_path(domain, digest),
            Self::Ref(id, rev) => ref_rel_path(id, rev),
            Self::Proof(id, rev) => proof_rel_path(id, rev),
        }
    }

    pub(crate) fn limit(self) -> u64 {
        match self {
            Self::Meta => MAX_META_BYTES,
            _ => MAX_CIPHERTEXT_BYTES,
        }
    }
}

pub(crate) fn vault_meta_bytes(meta: &VaultMeta) -> Result<Bytes, VaultError> {
    let mut bytes = serde_json::to_vec_pretty(meta)
        .map_err(|e| VaultError::Backend(format!("serialize vault meta: {e}")))?;
    bytes.push(b'\n');
    Ok(Bytes::from(bytes))
}

pub(crate) fn parse_meta(bytes: &[u8]) -> Result<VaultMeta, VaultError> {
    serde_json::from_slice(bytes).map_err(|_| VaultError::Backend("invalid vault metadata".into()))
}

pub(crate) trait Store: Send + Sync {
    fn id(&self) -> &str;

    fn root_path(&self) -> Option<&Path> {
        None
    }

    fn fingerprint(&self) -> Option<[u8; 32]> {
        None
    }

    fn read(&self, entry: Entry<'_>) -> impl Future<Output = Result<Bytes, VaultError>> + Send;
    fn initialize_meta(
        &self,
        meta: &VaultMeta,
    ) -> impl Future<Output = Result<(), VaultError>> + Send {
        async move { self.write(Entry::Meta, vault_meta_bytes(meta)?).await }
    }
    fn write(
        &self,
        entry: Entry<'_>,
        data: Bytes,
    ) -> impl Future<Output = Result<(), VaultError>> + Send;
    fn head(
        &self,
        domain: KeyDomain,
        digest: &Blake3Digest,
    ) -> impl Future<Output = Result<Option<u64>, VaultError>> + Send;
    fn refs(
        &self,
        case: Option<&CaseId>,
    ) -> impl Future<Output = Result<Vec<RefKey>, VaultError>> + Send;
    fn health(&self) -> impl Future<Output = Result<BackendHealth, VaultError>> + Send;
}

impl<T: Store> SanitizedVaultReader for T {
    fn backend_id(&self) -> &str {
        self.id()
    }

    fn get_sanitized_object<'a>(
        &'a self,
        digest: &'a Blake3Digest,
    ) -> BoxFuture<'a, Result<Bytes, VaultError>> {
        self.get_object(KeyDomain::Sanitized, digest)
    }

    fn head_sanitized_object<'a>(
        &'a self,
        digest: &'a Blake3Digest,
    ) -> BoxFuture<'a, Result<Option<u64>, VaultError>> {
        self.head_object(KeyDomain::Sanitized, digest)
    }

    fn get_ref<'a>(
        &'a self,
        case_id: &'a CaseId,
        revision: RevisionNumber,
    ) -> BoxFuture<'a, Result<Bytes, VaultError>> {
        Box::pin(async move { self.read(Entry::Ref(case_id, revision)).await })
    }

    fn list_refs<'a>(
        &'a self,
        case_id: Option<&'a CaseId>,
    ) -> BoxFuture<'a, Result<Vec<RefKey>, VaultError>> {
        Box::pin(async move {
            let mut refs = self.refs(case_id).await?;
            refs.sort_unstable();
            Ok(refs)
        })
    }

    fn get_vault_meta(&self) -> BoxFuture<'_, Result<VaultMeta, VaultError>> {
        Box::pin(async move { parse_meta(&self.read(Entry::Meta).await?) })
    }

    fn health_check(&self) -> BoxFuture<'_, Result<BackendHealth, VaultError>> {
        Box::pin(async move { self.health().await })
    }
}

impl<T: Store> VaultBackend for T {
    fn local_root(&self) -> Option<&Path> {
        self.root_path()
    }

    fn storage_fingerprint(&self) -> Option<[u8; 32]> {
        self.fingerprint()
    }

    fn put_vault_meta<'a>(&'a self, meta: &'a VaultMeta) -> BoxFuture<'a, Result<(), VaultError>> {
        Box::pin(async move { self.write(Entry::Meta, vault_meta_bytes(meta)?).await })
    }

    fn initialize_vault_meta<'a>(
        &'a self,
        meta: &'a VaultMeta,
    ) -> BoxFuture<'a, Result<(), VaultError>> {
        Box::pin(self.initialize_meta(meta))
    }

    fn put_object<'a>(
        &'a self,
        domain: KeyDomain,
        digest: &'a Blake3Digest,
        ciphertext: Bytes,
    ) -> BoxFuture<'a, Result<(), VaultError>> {
        Box::pin(async move { self.write(Entry::Object(domain, digest), ciphertext).await })
    }

    fn get_object<'a>(
        &'a self,
        domain: KeyDomain,
        digest: &'a Blake3Digest,
    ) -> BoxFuture<'a, Result<Bytes, VaultError>> {
        Box::pin(async move { self.read(Entry::Object(domain, digest)).await })
    }

    fn head_object<'a>(
        &'a self,
        domain: KeyDomain,
        digest: &'a Blake3Digest,
    ) -> BoxFuture<'a, Result<Option<u64>, VaultError>> {
        Box::pin(async move { self.head(domain, digest).await })
    }

    fn put_ref<'a>(
        &'a self,
        case_id: &'a CaseId,
        revision: RevisionNumber,
        ciphertext: Bytes,
    ) -> BoxFuture<'a, Result<(), VaultError>> {
        Box::pin(async move { self.write(Entry::Ref(case_id, revision), ciphertext).await })
    }

    fn put_proof<'a>(
        &'a self,
        case_id: &'a CaseId,
        revision: RevisionNumber,
        proof_json: Bytes,
    ) -> BoxFuture<'a, Result<(), VaultError>> {
        Box::pin(async move {
            self.write(Entry::Proof(case_id, revision), proof_json)
                .await
        })
    }
}
