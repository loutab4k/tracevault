pub mod backend;
pub mod cas;
pub mod crypto;
#[cfg(feature = "raw-custody")]
pub mod workflow;

use std::future::Future;
use std::pin::Pin;

use bytes::Bytes;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tv_spec::{Blake3Digest, CaseId, KeyDomain, RevisionNumber, SpecError};

pub use backend::{BackendConfig, OpenDalVault};
pub use cas::{
    DEFAULT_MAX_DECOMPRESSED_BYTES, blake3_of, domain_for_staged_path, object_rel_path,
    open_sanitized_object, open_sanitized_pack, pack_rel_path, proof_rel_path, ref_rel_path,
    seal_sanitized_object, seal_sanitized_pack,
};
pub use crypto::AgeSanitizedKeyRing;

#[cfg(feature = "raw-custody")]
pub use cas::{open_raw_object, seal_raw_object};
#[cfg(feature = "raw-custody")]
pub use crypto::AgeRawKeyRing;
#[cfg(feature = "raw-custody")]
pub use workflow::{UploadVerifyReport, scrub_revision, upload_and_verify_revision};

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Debug, Error)]
pub enum VaultError {
    #[error("object not found: {0}")]
    NotFound(String),

    #[error("cryptographic failure: {0}")]
    Crypto(String),

    #[error("integrity mismatch: expected {expected}, got {actual}")]
    IntegrityMismatch { expected: String, actual: String },

    #[error("backend error: {0}")]
    Backend(String),

    #[error("key domain violation: {0}")]
    KeyDomainViolation(&'static str),

    #[error(transparent)]
    Spec(#[from] SpecError),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefKey {
    pub case_id: CaseId,
    pub revision: RevisionNumber,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultMeta {
    pub format_version: String,
    pub hash_algorithm: String,
    pub raw_recipient: String,
    pub sanitized_recipient: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackendHealth {
    pub backend_id: String,
    pub scheme: String,
    pub reachable: bool,
    pub detail: String,
}

pub trait SanitizedKeyRing: Send + Sync {
    fn encrypt_sanitized(&self, plaintext: &[u8]) -> Result<Bytes, VaultError>;
    fn decrypt_sanitized(&self, ciphertext: &[u8]) -> Result<Bytes, VaultError>;
}

#[cfg(feature = "raw-custody")]
pub trait RawKeyRing: Send + Sync {
    fn encrypt_raw(&self, plaintext: &[u8]) -> Result<Bytes, VaultError>;
    fn decrypt_raw(&self, ciphertext: &[u8]) -> Result<Bytes, VaultError>;
}

pub trait SanitizedVaultReader: Send + Sync {
    fn backend_id(&self) -> &str;

    fn get_sanitized_object<'a>(
        &'a self,
        digest: &'a Blake3Digest,
    ) -> BoxFuture<'a, Result<Bytes, VaultError>>;

    fn head_sanitized_object<'a>(
        &'a self,
        digest: &'a Blake3Digest,
    ) -> BoxFuture<'a, Result<Option<u64>, VaultError>>;

    fn get_ref<'a>(
        &'a self,
        case_id: &'a CaseId,
        revision: RevisionNumber,
    ) -> BoxFuture<'a, Result<Bytes, VaultError>>;

    fn list_refs<'a>(
        &'a self,
        case_id: Option<&'a CaseId>,
    ) -> BoxFuture<'a, Result<Vec<RefKey>, VaultError>>;

    fn get_vault_meta(&self) -> BoxFuture<'_, Result<VaultMeta, VaultError>>;

    fn health_check(&self) -> BoxFuture<'_, Result<BackendHealth, VaultError>>;
}

pub trait VaultBackend: SanitizedVaultReader {
    fn put_vault_meta<'a>(&'a self, meta: &'a VaultMeta) -> BoxFuture<'a, Result<(), VaultError>>;

    fn put_object<'a>(
        &'a self,
        domain: KeyDomain,
        digest: &'a Blake3Digest,
        ciphertext: Bytes,
    ) -> BoxFuture<'a, Result<(), VaultError>>;

    fn get_object<'a>(
        &'a self,
        domain: KeyDomain,
        digest: &'a Blake3Digest,
    ) -> BoxFuture<'a, Result<Bytes, VaultError>>;

    fn head_object<'a>(
        &'a self,
        domain: KeyDomain,
        digest: &'a Blake3Digest,
    ) -> BoxFuture<'a, Result<Option<u64>, VaultError>>;

    fn put_ref<'a>(
        &'a self,
        case_id: &'a CaseId,
        revision: RevisionNumber,
        ciphertext: Bytes,
    ) -> BoxFuture<'a, Result<(), VaultError>>;

    fn put_proof<'a>(
        &'a self,
        case_id: &'a CaseId,
        revision: RevisionNumber,
        proof_json: Bytes,
    ) -> BoxFuture<'a, Result<(), VaultError>>;
}
