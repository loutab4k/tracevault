use bytes::Bytes;

pub use crate::cas::{open_raw_object, seal_raw_object};
pub use crate::crypto::AgeRawKeyRing;
pub use crate::workflow::{
    UploadVerifyReport, scrub_revision, upload_and_verify_revision,
    upload_and_verify_revision_with_manifest_bytes,
};
use crate::{VaultError, cas};

pub trait RawKeyRing: Send + Sync {
    fn encrypt_raw(&self, plaintext: &[u8]) -> Result<Bytes, VaultError>;
    fn decrypt_raw(&self, ciphertext: &[u8]) -> Result<Bytes, VaultError>;

    fn encrypt_raw_zstd(&self, plaintext: &[u8]) -> Result<Bytes, VaultError> {
        let mut compressed = Vec::new();
        cas::compress_into(&mut compressed, plaintext)?;
        self.encrypt_raw(&compressed)
    }

    fn decrypt_raw_zstd(&self, ciphertext: &[u8], limit: u64) -> Result<Bytes, VaultError> {
        cas::decompress_bounded(self.decrypt_raw(ciphertext)?.as_ref(), limit)
    }
}
