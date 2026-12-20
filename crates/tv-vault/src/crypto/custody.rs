use std::fmt;
use std::path::Path;

use age::pq::{Identity, Recipient};
use bytes::Bytes;
use secrecy::SecretString;

use super::{
    decrypt_reader, decrypt_with_identity, encrypt_bytes, encrypt_for_recipient,
    load_identity_file_checked, parse_identity, save_identity_file_0600,
};
use crate::cas::{compress_into, decompress_bounded};
use crate::{RawKeyRing, VaultError};

pub struct AgeRawKeyRing {
    identity: Identity,
    recipient: Recipient,
}

impl fmt::Debug for AgeRawKeyRing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AgeRawKeyRing")
            .field("recipient", &self.recipient.to_string())
            .finish_non_exhaustive()
    }
}

impl AgeRawKeyRing {
    #[must_use]
    pub fn generate() -> Self {
        let identity = Identity::generate();
        let recipient = identity.to_public();
        Self {
            identity,
            recipient,
        }
    }

    pub fn from_secret(secret: &SecretString) -> Result<Self, VaultError> {
        let identity = parse_identity(secret)?;
        let recipient = identity.to_public();
        Ok(Self {
            identity,
            recipient,
        })
    }

    pub fn load_file(path: &Path) -> Result<Self, VaultError> {
        let identity = load_identity_file_checked(path)?;
        let recipient = identity.to_public();
        Ok(Self {
            identity,
            recipient,
        })
    }

    pub fn save_file_0600(&self, path: &Path) -> Result<(), VaultError> {
        save_identity_file_0600(&self.identity, path)
    }

    #[must_use]
    pub fn recipient_string(&self) -> String {
        self.recipient.to_string()
    }
}

impl RawKeyRing for AgeRawKeyRing {
    fn encrypt_raw(&self, plaintext: &[u8]) -> Result<Bytes, VaultError> {
        encrypt_bytes(&self.recipient, plaintext)
    }

    fn decrypt_raw(&self, ciphertext: &[u8]) -> Result<Bytes, VaultError> {
        decrypt_with_identity(&self.identity, ciphertext)
    }

    fn encrypt_raw_zstd(&self, plaintext: &[u8]) -> Result<Bytes, VaultError> {
        encrypt_for_recipient(&self.recipient, |writer| compress_into(writer, plaintext))
    }

    fn decrypt_raw_zstd(&self, ciphertext: &[u8], limit: u64) -> Result<Bytes, VaultError> {
        decompress_bounded(decrypt_reader(&self.identity, ciphertext)?, limit)
    }
}
