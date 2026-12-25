mod config;

use std::path::Path;

use bytes::Bytes;
use tv_spec::{Blake3Digest, CaseId, KeyDomain, RevisionNumber};
use tv_vault::{
    BackendHealth, BoxFuture, RefKey, SanitizedVaultReader, VaultBackend, VaultError, VaultMeta,
};

use crate::paths::VaultPaths;
pub use config::VaultOptions;
pub(crate) use config::{TokenSource, http_backend};

pub(crate) struct Backend(Box<dyn VaultBackend>);

impl Backend {
    pub(crate) fn new(backend: impl VaultBackend + 'static) -> Self {
        Self(Box::new(backend))
    }

    pub(crate) fn open(paths: &VaultPaths) -> Result<Self, (u8, String)> {
        paths.options.connect(paths, false)
    }

    pub(crate) fn initialize(paths: &VaultPaths) -> Result<Self, (u8, String)> {
        paths.options.connect(paths, true)
    }
}

type Request<'a, T> = BoxFuture<'a, Result<T, VaultError>>;

impl SanitizedVaultReader for Backend {
    fn backend_id(&self) -> &str {
        self.0.backend_id()
    }

    fn get_sanitized_object<'a>(&'a self, digest: &'a Blake3Digest) -> Request<'a, Bytes> {
        self.0.get_sanitized_object(digest)
    }

    fn head_sanitized_object<'a>(&'a self, digest: &'a Blake3Digest) -> Request<'a, Option<u64>> {
        self.0.head_sanitized_object(digest)
    }

    fn get_ref<'a>(&'a self, id: &'a CaseId, rev: RevisionNumber) -> Request<'a, Bytes> {
        self.0.get_ref(id, rev)
    }

    fn list_refs<'a>(&'a self, id: Option<&'a CaseId>) -> Request<'a, Vec<RefKey>> {
        self.0.list_refs(id)
    }

    fn get_vault_meta(&self) -> Request<'_, VaultMeta> {
        self.0.get_vault_meta()
    }

    fn health_check(&self) -> Request<'_, BackendHealth> {
        self.0.health_check()
    }
}

impl VaultBackend for Backend {
    fn local_root(&self) -> Option<&Path> {
        self.0.local_root()
    }

    fn storage_fingerprint(&self) -> Option<[u8; 32]> {
        self.0.storage_fingerprint()
    }

    fn put_vault_meta<'a>(&'a self, meta: &'a VaultMeta) -> Request<'a, ()> {
        self.0.put_vault_meta(meta)
    }

    fn initialize_vault_meta<'a>(&'a self, meta: &'a VaultMeta) -> Request<'a, ()> {
        self.0.initialize_vault_meta(meta)
    }

    fn put_object<'a>(
        &'a self,
        domain: KeyDomain,
        digest: &'a Blake3Digest,
        data: Bytes,
    ) -> Request<'a, ()> {
        self.0.put_object(domain, digest, data)
    }

    fn get_object<'a>(&'a self, domain: KeyDomain, digest: &'a Blake3Digest) -> Request<'a, Bytes> {
        self.0.get_object(domain, digest)
    }

    fn head_object<'a>(
        &'a self,
        domain: KeyDomain,
        digest: &'a Blake3Digest,
    ) -> Request<'a, Option<u64>> {
        self.0.head_object(domain, digest)
    }

    fn put_ref<'a>(&'a self, id: &'a CaseId, rev: RevisionNumber, data: Bytes) -> Request<'a, ()> {
        self.0.put_ref(id, rev, data)
    }

    fn put_proof<'a>(
        &'a self,
        id: &'a CaseId,
        rev: RevisionNumber,
        data: Bytes,
    ) -> Request<'a, ()> {
        self.0.put_proof(id, rev, data)
    }
}
