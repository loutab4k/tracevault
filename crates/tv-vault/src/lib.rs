pub mod backend;
pub mod cas;
pub mod crypto;
mod fs_guard;
#[cfg(feature = "remote-http")]
pub mod http_backend;
pub mod local_fs;
pub mod replicate;
mod revision;
mod store;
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
    open_sanitized_object, pack_rel_path, proof_rel_path, ref_rel_path, seal_sanitized_object,
};
pub use crypto::AgeSanitizedKeyRing;
#[cfg(feature = "remote-http")]
pub use http_backend::*;
pub use local_fs::LocalFsVault;
pub use replicate::{ReplicationOutcome, ReplicationReport, replicate_revision_opaque};

#[cfg(feature = "raw-custody")]
mod custody;
#[cfg(feature = "raw-custody")]
pub use custody::*;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Debug, Error)]
pub enum VaultError {
    #[error("object not found: {0}")]
    NotFound(String),

    #[error("vault conflict: {0}")]
    Conflict(String),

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

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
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

impl VaultMeta {
    pub fn validate(&self) -> Result<(), VaultError> {
        let raw = self.raw_recipient.trim();
        let sanitized = self.sanitized_recipient.trim();
        if raw.is_empty()
            || sanitized.is_empty()
            || raw == sanitized
            || raw != self.raw_recipient
            || sanitized != self.sanitized_recipient
        {
            return Err(VaultError::KeyDomainViolation(
                "expected distinct, nonempty vault recipients without surrounding whitespace",
            ));
        }
        if self.format_version.trim().is_empty() || self.hash_algorithm.trim().is_empty() {
            return Err(VaultError::Backend(
                "missing vault format or hash algorithm".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackendHealthStatus {
    Ready,
    Uninitialized,
    Unreachable,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackendHealth {
    pub backend_id: String,
    pub scheme: String,
    pub status: BackendHealthStatus,
    pub reachable: bool,
    pub detail: String,
}

impl BackendHealth {
    #[must_use]
    pub fn ready(
        backend_id: impl Into<String>,
        scheme: impl Into<String>,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            backend_id: backend_id.into(),
            scheme: scheme.into(),
            status: BackendHealthStatus::Ready,
            reachable: true,
            detail: detail.into(),
        }
    }

    #[must_use]
    pub fn uninitialized(
        backend_id: impl Into<String>,
        scheme: impl Into<String>,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            backend_id: backend_id.into(),
            scheme: scheme.into(),
            status: BackendHealthStatus::Uninitialized,
            reachable: true,
            detail: detail.into(),
        }
    }

    #[must_use]
    pub fn unreachable(
        backend_id: impl Into<String>,
        scheme: impl Into<String>,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            backend_id: backend_id.into(),
            scheme: scheme.into(),
            status: BackendHealthStatus::Unreachable,
            reachable: false,
            detail: detail.into(),
        }
    }
}

pub trait SanitizedKeyRing: Send + Sync {
    /// An empty recipient disables replication for key providers without a public identity.
    fn recipient_string(&self) -> String {
        String::new()
    }

    fn encrypt_sanitized(&self, plaintext: &[u8]) -> Result<Bytes, VaultError>;
    fn decrypt_sanitized(&self, ciphertext: &[u8]) -> Result<Bytes, VaultError>;

    /// Wrappers should forward both zstd methods to preserve the provider's streaming path.
    fn encrypt_sanitized_zstd(&self, plaintext: &[u8]) -> Result<Bytes, VaultError> {
        let mut compressed = Vec::new();
        cas::compress_into(&mut compressed, plaintext)?;
        self.encrypt_sanitized(&compressed)
    }

    fn decrypt_sanitized_zstd(&self, ciphertext: &[u8], limit: u64) -> Result<Bytes, VaultError> {
        cas::decompress_bounded(self.decrypt_sanitized(ciphertext)?.as_ref(), limit)
    }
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
    fn local_root(&self) -> Option<&std::path::Path> {
        None
    }

    /// Equal fingerprints identify known aliases, independent of the configured backend label.
    fn storage_fingerprint(&self) -> Option<[u8; 32]> {
        None
    }

    fn put_vault_meta<'a>(&'a self, meta: &'a VaultMeta) -> BoxFuture<'a, Result<(), VaultError>>;

    /// Create only if absent. Implementations with replaceable metadata must override this.
    fn initialize_vault_meta<'a>(
        &'a self,
        meta: &'a VaultMeta,
    ) -> BoxFuture<'a, Result<(), VaultError>> {
        self.put_vault_meta(meta)
    }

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
