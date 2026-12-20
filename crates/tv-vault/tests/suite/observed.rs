use std::sync::atomic::{AtomicUsize, Ordering};

use bytes::Bytes;
use tv_spec::{Blake3Digest, CaseId, KeyDomain, RevisionNumber};
use tv_vault::{
    BackendHealth, BoxFuture, OpenDalVault, RefKey, SanitizedVaultReader, VaultBackend, VaultError,
    VaultMeta,
};

#[derive(Debug)]
pub struct Observed {
    pub store: OpenDalVault,
    pub reads: AtomicUsize,
    pub writes: AtomicUsize,
    pub ref_writes: AtomicUsize,
    pub ref_reads: AtomicUsize,
    pub proof_writes: AtomicUsize,
    pub corrupt_object: bool,
    pub corrupt_ref: bool,
}

impl Observed {
    pub fn new(id: &str) -> Result<Self, VaultError> {
        Ok(Self {
            store: OpenDalVault::memory(id)?,
            reads: AtomicUsize::new(0),
            writes: AtomicUsize::new(0),
            ref_writes: AtomicUsize::new(0),
            ref_reads: AtomicUsize::new(0),
            proof_writes: AtomicUsize::new(0),
            corrupt_object: false,
            corrupt_ref: false,
        })
    }

    pub fn object_reads(&self) -> usize {
        self.reads.swap(0, Ordering::SeqCst)
    }
}

impl SanitizedVaultReader for Observed {
    fn backend_id(&self) -> &str {
        self.store.backend_id()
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
        id: &'a CaseId,
        rev: RevisionNumber,
    ) -> BoxFuture<'a, Result<Bytes, VaultError>> {
        self.ref_reads.fetch_add(1, Ordering::SeqCst);
        self.store.get_ref(id, rev)
    }

    fn list_refs<'a>(
        &'a self,
        case: Option<&'a CaseId>,
    ) -> BoxFuture<'a, Result<Vec<RefKey>, VaultError>> {
        self.store.list_refs(case)
    }

    fn get_vault_meta(&self) -> BoxFuture<'_, Result<VaultMeta, VaultError>> {
        self.store.get_vault_meta()
    }

    fn health_check(&self) -> BoxFuture<'_, Result<BackendHealth, VaultError>> {
        self.store.health_check()
    }
}

impl VaultBackend for Observed {
    fn put_vault_meta<'a>(&'a self, meta: &'a VaultMeta) -> BoxFuture<'a, Result<(), VaultError>> {
        self.store.put_vault_meta(meta)
    }

    fn put_object<'a>(
        &'a self,
        domain: KeyDomain,
        digest: &'a Blake3Digest,
        ciphertext: Bytes,
    ) -> BoxFuture<'a, Result<(), VaultError>> {
        self.writes.fetch_add(1, Ordering::SeqCst);
        let data = if self.corrupt_object {
            Bytes::from_static(b"damaged")
        } else {
            ciphertext
        };
        self.store.put_object(domain, digest, data)
    }

    fn get_object<'a>(
        &'a self,
        domain: KeyDomain,
        digest: &'a Blake3Digest,
    ) -> BoxFuture<'a, Result<Bytes, VaultError>> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        self.store.get_object(domain, digest)
    }

    fn head_object<'a>(
        &'a self,
        domain: KeyDomain,
        digest: &'a Blake3Digest,
    ) -> BoxFuture<'a, Result<Option<u64>, VaultError>> {
        self.store.head_object(domain, digest)
    }

    fn put_ref<'a>(
        &'a self,
        id: &'a CaseId,
        rev: RevisionNumber,
        ciphertext: Bytes,
    ) -> BoxFuture<'a, Result<(), VaultError>> {
        self.ref_writes.fetch_add(1, Ordering::SeqCst);
        let data = if self.corrupt_ref {
            Bytes::from_static(b"damaged")
        } else {
            ciphertext
        };
        self.store.put_ref(id, rev, data)
    }

    fn put_proof<'a>(
        &'a self,
        id: &'a CaseId,
        rev: RevisionNumber,
        proof: Bytes,
    ) -> BoxFuture<'a, Result<(), VaultError>> {
        self.proof_writes.fetch_add(1, Ordering::SeqCst);
        self.store.put_proof(id, rev, proof)
    }
}
