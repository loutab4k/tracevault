use std::{fs::File, io::Read, path::Path};

use bytes::Bytes;
use futures_util::FutureExt;
use tv_spec::{Blake3Digest, CaseId, KeyDomain, RevisionNumber};
use tv_vault::{
    LocalFsVault, RefKey, SanitizedVaultReader, VaultBackend, VaultError, VaultMeta,
    object_rel_path, proof_rel_path,
};

use crate::{
    DaemonError,
    paths::{open_checked, resolve_config_path},
};

pub(crate) const MAX_META: usize = 1024 * 1024;
pub(crate) const MAX_PROOF_BYTES: usize = 64 * 1024;
pub(crate) const AGE_HEADER: &[u8] = b"age-encryption.org/v1\n";

/// Synchronous, size-bounded access to a write-once local ciphertext vault.
#[derive(Debug, Clone)]
pub struct OpaqueCasStore {
    pub(crate) vault: LocalFsVault,
    pub(crate) max_object_bytes: usize,
}

pub(crate) fn check_key_binding(meta: &VaultMeta, recipient: &str) -> Result<(), DaemonError> {
    if meta.sanitized_recipient != recipient || meta.raw_recipient == recipient {
        return Err(DaemonError::Conflict);
    }
    Ok(())
}

// LocalFsVault performs synchronous I/O on first poll. Never nest a runtime in sync callers.
fn local<T>(operation: impl Future<Output = Result<T, VaultError>>) -> Result<T, DaemonError> {
    operation
        .now_or_never()
        .ok_or(DaemonError::Unavailable)?
        .map_err(Into::into)
}

fn check_size(size: u64, cap: usize) -> Result<(), DaemonError> {
    if size > cap as u64 {
        return Err(DaemonError::TooLarge);
    }
    Ok(())
}

impl OpaqueCasStore {
    /// Open a dedicated vault. Existing objects and refs may only be replayed byte for byte.
    pub fn new(root: impl AsRef<Path>, max_object_bytes: usize) -> Result<Self, DaemonError> {
        if max_object_bytes == 0 || root.as_ref().as_os_str().is_empty() {
            return Err(DaemonError::Invalid);
        }
        let root = resolve_config_path(root.as_ref())?;
        let vault = LocalFsVault::open_or_create(root)?.with_noclobber_writes(true);
        Ok(Self {
            vault,
            max_object_bytes,
        })
    }

    /// Read and validate the stored recipient pair and format.
    pub fn get_vault_meta(&self) -> Result<VaultMeta, DaemonError> {
        let meta = local(self.vault.get_vault_meta())?;
        meta.validate().map_err(|_| DaemonError::Conflict)?;
        Ok(meta)
    }

    /// Initialize metadata once or accept the same metadata on retry.
    pub fn put_vault_meta(&self, meta: &VaultMeta) -> Result<(), DaemonError> {
        meta.validate().map_err(|_| DaemonError::Invalid)?;
        local(self.vault.initialize_vault_meta(meta))
    }

    fn validate_ciphertext(&self, data: &[u8]) -> Result<(), DaemonError> {
        check_size(data.len() as u64, self.max_object_bytes)?;
        if !data.starts_with(AGE_HEADER) || data.len() == AGE_HEADER.len() {
            return Err(DaemonError::Invalid);
        }
        Ok(())
    }

    /// Publish age-framed ciphertext in one key domain.
    pub fn put_object(
        &self,
        domain: KeyDomain,
        digest: &Blake3Digest,
        data: &[u8],
    ) -> Result<(), DaemonError> {
        check_size(data.len() as u64, self.max_object_bytes)?;
        self.publish_object(domain, digest, Bytes::copy_from_slice(data))
    }

    pub(crate) fn publish_object(
        &self,
        domain: KeyDomain,
        digest: &Blake3Digest,
        data: Bytes,
    ) -> Result<(), DaemonError> {
        self.validate_ciphertext(&data)?;
        local(self.vault.put_object(domain, digest, data))
    }

    /// Read a whole ciphertext after applying the configured size cap.
    pub fn get_object(
        &self,
        domain: KeyDomain,
        digest: &Blake3Digest,
    ) -> Result<Bytes, DaemonError> {
        self.head_object(domain, digest)?;
        let data = local(self.vault.get_object(domain, digest))?;
        check_size(data.len() as u64, self.max_object_bytes)?;
        Ok(data)
    }

    /// Return the size of an existing object without loading its contents.
    pub fn head_object(
        &self,
        domain: KeyDomain,
        digest: &Blake3Digest,
    ) -> Result<Option<u64>, DaemonError> {
        let length = local(self.vault.head_object(domain, digest))?;
        if let Some(size) = length {
            check_size(size, self.max_object_bytes)?;
        }
        Ok(length)
    }

    pub(crate) fn open_object(
        &self,
        domain: KeyDomain,
        digest: &Blake3Digest,
    ) -> Result<(File, u64), DaemonError> {
        let size = self
            .head_object(domain, digest)?
            .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::NotFound))?;
        let path = self.vault.root().join(object_rel_path(domain, digest));
        let (file, meta) = open_checked(&path)?;
        if meta.len() != size || self.head_object(domain, digest)? != Some(size) {
            return Err(DaemonError::Conflict);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if meta.permissions().mode() & 0o7777 != 0o600 {
                file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
            }
        }
        Ok((file, size))
    }

    /// Publish an immutable age-framed revision manifest.
    pub fn put_ref(
        &self,
        id: &CaseId,
        rev: RevisionNumber,
        data: &[u8],
    ) -> Result<(), DaemonError> {
        check_size(data.len() as u64, self.max_object_bytes)?;
        self.publish_ref(id, rev, Bytes::copy_from_slice(data))
    }

    pub(crate) fn publish_ref(
        &self,
        id: &CaseId,
        rev: RevisionNumber,
        data: Bytes,
    ) -> Result<(), DaemonError> {
        self.validate_ciphertext(&data)?;
        local(self.vault.put_ref(id, rev, data))
    }

    /// Read an encrypted revision manifest.
    pub fn get_ref(&self, id: &CaseId, rev: RevisionNumber) -> Result<Bytes, DaemonError> {
        let data = local(self.vault.get_ref(id, rev))?;
        check_size(data.len() as u64, self.max_object_bytes)?;
        Ok(data)
    }

    /// Replace a proof only with a complete JSON document of at most 64 KiB.
    pub fn put_proof(
        &self,
        id: &CaseId,
        rev: RevisionNumber,
        data: &[u8],
    ) -> Result<(), DaemonError> {
        if data.len() > MAX_PROOF_BYTES {
            return Err(DaemonError::Invalid);
        }
        serde_json::from_slice::<serde_json::Value>(data).map_err(DaemonError::Json)?;
        local(self.vault.put_proof(id, rev, Bytes::copy_from_slice(data)))
    }

    /// Read the last published proof with the upload cap.
    pub fn get_proof(&self, id: &CaseId, rev: RevisionNumber) -> Result<Bytes, DaemonError> {
        let (file, meta) = open_checked(&self.vault.root().join(proof_rel_path(id, rev)))?;
        check_size(meta.len(), MAX_PROOF_BYTES)?;
        let mut bytes = Vec::new();
        file.take(MAX_PROOF_BYTES as u64 + 1)
            .read_to_end(&mut bytes)?;
        check_size(bytes.len() as u64, MAX_PROOF_BYTES)?;
        Ok(bytes.into())
    }

    /// List canonical case and revision keys in sorted order.
    pub fn list_refs(&self) -> Result<Vec<RefKey>, DaemonError> {
        local(self.vault.list_refs(None))
    }
}
