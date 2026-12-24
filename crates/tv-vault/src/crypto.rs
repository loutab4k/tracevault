use std::fmt;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::Path;
use std::str::FromStr;

use age::pq::{Identity, Recipient};
use bytes::Bytes;
use secrecy::{ExposeSecret, SecretString};

use crate::cas::{compress_into, decompress_bounded};
use crate::fs_guard::{check_identity, file_metadata};
#[cfg(unix)]
use crate::fs_guard::{private_file, sync_directory};
use crate::{SanitizedKeyRing, VaultError};

#[cfg(feature = "raw-custody")]
mod custody;
#[cfg(feature = "raw-custody")]
pub use custody::*;

const MAX_PLAINTEXT_DECRYPT_BYTES: u64 = 256 * 1024 * 1024;
const MAX_IDENTITY_FILE_BYTES: u64 = 64 * 1024;

fn encrypt_for_recipient(
    recipient: &Recipient,
    fill: impl FnOnce(&mut dyn Write) -> Result<(), VaultError>,
) -> Result<Bytes, VaultError> {
    let encryptor =
        age::Encryptor::with_recipients(std::iter::once(recipient as &dyn age::Recipient))
            .map_err(|e| VaultError::Crypto(format!("init age encryptor failed: {e}")))?;
    let mut writer = encryptor
        .wrap_output(Vec::new())
        .map_err(|e| VaultError::Crypto(format!("wrap age output failed: {e}")))?;
    fill(&mut writer)?;
    writer
        .finish()
        .map(Bytes::from)
        .map_err(|e| VaultError::Crypto(format!("finish age encryption failed: {e}")))
}

fn encrypt_bytes(recipient: &Recipient, plaintext: &[u8]) -> Result<Bytes, VaultError> {
    encrypt_for_recipient(recipient, |writer| {
        writer
            .write_all(plaintext)
            .map_err(|e| VaultError::Crypto(format!("write age plaintext failed: {e}")))
    })
}

fn decrypt_reader<'a>(
    identity: &Identity,
    ciphertext: &'a [u8],
) -> Result<impl Read + use<'a>, VaultError> {
    let decryptor = age::Decryptor::new_buffered(ciphertext)
        .map_err(|e| VaultError::Crypto(format!("parse age header failed: {e}")))?;
    decryptor
        .decrypt(std::iter::once(identity as &dyn age::Identity))
        .map_err(|e| VaultError::Crypto(format!("age decryption failed: {e}")))
}

fn decrypt_with_identity(identity: &Identity, ciphertext: &[u8]) -> Result<Bytes, VaultError> {
    let mut reader = decrypt_reader(identity, ciphertext)?;
    let mut out = Vec::new();
    reader
        .by_ref()
        .take(MAX_PLAINTEXT_DECRYPT_BYTES.saturating_add(1))
        .read_to_end(&mut out)
        .map_err(|e| VaultError::Crypto(format!("read age plaintext failed: {e}")))?;
    if (out.len() as u64) > MAX_PLAINTEXT_DECRYPT_BYTES {
        return Err(VaultError::Crypto(
            "decrypted age stream exceeded 256 MiB cap".to_owned(),
        ));
    }
    Ok(Bytes::from(out))
}

fn parse_identity(secret: &SecretString) -> Result<Identity, VaultError> {
    Identity::from_str(secret.expose_secret().trim())
        .map_err(|_| VaultError::Crypto("invalid age identity".into()))
}

fn verify_parent_non_symlink(path: &Path) -> Result<(), VaultError> {
    let Some(parent) = path.parent() else {
        return Ok(());
    };
    if parent.as_os_str().is_empty() {
        return Ok(());
    }
    match fs::symlink_metadata(parent) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => Err(VaultError::Crypto(
            "identity parent path must be a non-symlink directory".to_owned(),
        )),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(VaultError::Crypto(format!(
            "stat identity parent failed: {e}"
        ))),
    }
}

fn load_identity_file_checked(path: &Path) -> Result<Identity, VaultError> {
    verify_parent_non_symlink(path)?;
    let lstat =
        file_metadata(path)?.ok_or_else(|| VaultError::Crypto("missing identity file".into()))?;
    let file = File::open(path)?;
    check_identity(&lstat, &file)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = file.metadata()?.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(VaultError::Crypto(format!(
                "identity file permissions {mode:04o} are too broad; expected 0600"
            )));
        }
    }

    let mut raw = String::new();
    Read::take(file, MAX_IDENTITY_FILE_BYTES.saturating_add(1))
        .read_to_string(&mut raw)
        .map_err(|e| VaultError::Crypto(format!("read identity file failed: {e}")))?;
    let secret_buf = SecretString::from(raw);
    if (secret_buf.expose_secret().len() as u64) > MAX_IDENTITY_FILE_BYTES {
        return Err(VaultError::Crypto(
            "identity file exceeded 64 KiB cap".to_owned(),
        ));
    }
    let line = secret_buf
        .expose_secret()
        .lines()
        .map(str::trim)
        .find(|ln| !ln.is_empty() && !ln.starts_with('#'))
        .ok_or_else(|| VaultError::Crypto("identity file contains no key line".to_owned()))?;
    parse_identity(&SecretString::from(line.to_owned()))
}

fn save_identity_file_0600(identity: &Identity, path: &Path) -> Result<(), VaultError> {
    verify_parent_non_symlink(path)?;
    file_metadata(path)?;
    let parent = path
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    verify_parent_non_symlink(path)?;
    #[cfg(unix)]
    if parent.file_name().is_some() {
        use std::os::unix::fs::PermissionsExt;
        let meta = parent.symlink_metadata()?;
        let directory = File::open(parent)?;
        check_identity(&meta, &directory)?;
        directory.set_permissions(fs::Permissions::from_mode(0o700))?;
    }

    let mut staged = tempfile::NamedTempFile::new_in(parent)?;
    #[cfg(unix)]
    private_file(staged.as_file())?;
    writeln!(staged, "# public key: {}", identity.to_public())?;
    writeln!(staged, "{}", identity.to_string().expose_secret())?;
    staged.as_file().sync_all()?;
    verify_parent_non_symlink(path)?;
    file_metadata(path)?;
    let meta = file_metadata(staged.path())?
        .ok_or_else(|| VaultError::Crypto("missing staged identity".into()))?;
    check_identity(&meta, staged.as_file())?;
    staged
        .persist(path)
        .map_err(|e| VaultError::from(e.error))?;
    #[cfg(unix)]
    sync_directory(parent)?;
    Ok(())
}

pub struct AgeSanitizedKeyRing {
    identity: Identity,
    recipient: Recipient,
}

impl fmt::Debug for AgeSanitizedKeyRing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AgeSanitizedKeyRing")
            .field("recipient", &self.recipient.to_string())
            .finish_non_exhaustive()
    }
}

impl AgeSanitizedKeyRing {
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

impl SanitizedKeyRing for AgeSanitizedKeyRing {
    fn recipient_string(&self) -> String {
        self.recipient_string()
    }

    fn encrypt_sanitized(&self, plaintext: &[u8]) -> Result<Bytes, VaultError> {
        encrypt_bytes(&self.recipient, plaintext)
    }

    fn decrypt_sanitized(&self, ciphertext: &[u8]) -> Result<Bytes, VaultError> {
        decrypt_with_identity(&self.identity, ciphertext)
    }

    fn encrypt_sanitized_zstd(&self, plaintext: &[u8]) -> Result<Bytes, VaultError> {
        encrypt_for_recipient(&self.recipient, |writer| compress_into(writer, plaintext))
    }

    fn decrypt_sanitized_zstd(&self, ciphertext: &[u8], limit: u64) -> Result<Bytes, VaultError> {
        decompress_bounded(decrypt_reader(&self.identity, ciphertext)?, limit)
    }
}
