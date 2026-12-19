use std::fmt;
use std::fs::{self, File};
use std::io::{Cursor, Read, Write};
use std::path::Path;
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use age::pq::{Identity, Recipient};
use bytes::Bytes;
use secrecy::{ExposeSecret, SecretString};

use crate::{SanitizedKeyRing, VaultError};

#[cfg(feature = "raw-custody")]
use crate::RawKeyRing;

const MAX_PLAINTEXT_DECRYPT_BYTES: u64 = 256 * 1024 * 1024;
const MAX_IDENTITY_FILE_BYTES: u64 = 64 * 1024;

fn encrypt_for_recipient(recipient: &Recipient, plaintext: &[u8]) -> Result<Bytes, VaultError> {
    let encryptor =
        age::Encryptor::with_recipients(std::iter::once(recipient as &dyn age::Recipient))
            .map_err(|e| VaultError::Crypto(format!("init age encryptor failed: {e}")))?;
    let mut encrypted = Vec::with_capacity(plaintext.len() + 256);
    let mut writer = encryptor
        .wrap_output(&mut encrypted)
        .map_err(|e| VaultError::Crypto(format!("wrap age output failed: {e}")))?;
    writer
        .write_all(plaintext)
        .map_err(|e| VaultError::Crypto(format!("write age plaintext failed: {e}")))?;
    writer
        .finish()
        .map_err(|e| VaultError::Crypto(format!("finish age encryption failed: {e}")))?;
    Ok(Bytes::from(encrypted))
}

fn decrypt_with_identity(identity: &Identity, ciphertext: &[u8]) -> Result<Bytes, VaultError> {
    let decryptor = age::Decryptor::new(Cursor::new(ciphertext))
        .map_err(|e| VaultError::Crypto(format!("parse age header failed: {e}")))?;
    let mut reader = decryptor
        .decrypt(std::iter::once(identity as &dyn age::Identity))
        .map_err(|e| VaultError::Crypto(format!("age decryption failed: {e}")))?;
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
        .map_err(|e| VaultError::Crypto(format!("invalid age identity: {e}")))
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
    let lstat = fs::symlink_metadata(path)
        .map_err(|e| VaultError::Crypto(format!("stat identity file failed: {e}")))?;
    if lstat.file_type().is_symlink() || !lstat.is_file() {
        return Err(VaultError::Crypto(
            "identity file must be a regular non-symlink file".to_owned(),
        ));
    }

    let file = File::open(path)
        .map_err(|e| VaultError::Crypto(format!("open identity file failed: {e}")))?;
    let fstat = file
        .metadata()
        .map_err(|e| VaultError::Crypto(format!("fstat identity file failed: {e}")))?;
    if !fstat.is_file() {
        return Err(VaultError::Crypto(
            "identity file descriptor is not a regular file".to_owned(),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if lstat.dev() != fstat.dev() || lstat.ino() != fstat.ino() {
            return Err(VaultError::Crypto(
                "identity file changed between stat and open".to_owned(),
            ));
        }
        let mode = fstat.permissions().mode() & 0o777;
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

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn save_identity_file_0600(identity: &Identity, path: &Path) -> Result<(), VaultError> {
    verify_parent_non_symlink(path)?;
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(VaultError::Crypto(
            "refusing to overwrite symlink at identity path".to_owned(),
        ));
    }
    let parent = path
        .parent()
        .ok_or_else(|| VaultError::Crypto("identity path has no parent directory".to_owned()))?;
    fs::create_dir_all(parent)
        .map_err(|e| VaultError::Crypto(format!("create identity dir failed: {e}")))?;
    verify_parent_non_symlink(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(parent, fs::Permissions::from_mode(0o700))
            .map_err(|e| VaultError::Crypto(format!("chmod identity dir failed: {e}")))?;
    }

    let pid = std::process::id();
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let tmp = parent.join(format!(".agekey-tmp-{pid}-{nonce}-{seq}"));

    let mut raw_payload = format!("# public key: {}\n", identity.to_public());
    raw_payload.push_str(identity.to_string().expose_secret());
    raw_payload.push('\n');
    let payload = SecretString::from(raw_payload);

    let mut opts = fs::OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(&tmp)
        .map_err(|e| VaultError::Crypto(format!("create temp key file failed: {e}")))?;

    let write_res = (|| -> Result<(), VaultError> {
        f.write_all(payload.expose_secret().as_bytes())
            .map_err(|e| VaultError::Crypto(format!("write temp key file failed: {e}")))?;
        f.sync_all()
            .map_err(|e| VaultError::Crypto(format!("sync temp key file failed: {e}")))?;
        drop(f);
        fs::rename(&tmp, path)
            .map_err(|e| VaultError::Crypto(format!("install key file failed: {e}")))?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    write_res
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
    fn encrypt_sanitized(&self, plaintext: &[u8]) -> Result<Bytes, VaultError> {
        encrypt_for_recipient(&self.recipient, plaintext)
    }

    fn decrypt_sanitized(&self, ciphertext: &[u8]) -> Result<Bytes, VaultError> {
        decrypt_with_identity(&self.identity, ciphertext)
    }
}

#[cfg(feature = "raw-custody")]
pub struct AgeRawKeyRing {
    identity: Identity,
    recipient: Recipient,
}

#[cfg(feature = "raw-custody")]
impl fmt::Debug for AgeRawKeyRing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AgeRawKeyRing")
            .field("recipient", &self.recipient.to_string())
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "raw-custody")]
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

#[cfg(feature = "raw-custody")]
impl RawKeyRing for AgeRawKeyRing {
    fn encrypt_raw(&self, plaintext: &[u8]) -> Result<Bytes, VaultError> {
        encrypt_for_recipient(&self.recipient, plaintext)
    }

    fn decrypt_raw(&self, ciphertext: &[u8]) -> Result<Bytes, VaultError> {
        decrypt_with_identity(&self.identity, ciphertext)
    }
}
