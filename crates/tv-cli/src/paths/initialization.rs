use std::fs;
use std::io::{self, ErrorKind};
use std::path::Path;

use tv_index::directory::{MissingDirectory, checked_directory};
use tv_index::{DEFAULT_CACHE_MAX_BYTES, SecureCache, SqliteIndex};
use tv_vault::{
    AgeRawKeyRing, AgeSanitizedKeyRing, SanitizedVaultReader, VaultBackend, VaultError, VaultMeta,
};

use super::VaultPaths;
use crate::backend::Backend;
use crate::commands::{CommandResult, failure, invalid_argument};

pub(crate) fn ensure_private_dir(dir: &Path) -> Result<(), String> {
    let resolved = checked_directory(dir, MissingDirectory::CreatePrivate)
        .map_err(|e| format!("prepare private directory {}: {e}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        use std::os::unix::fs::PermissionsExt;
        let before = resolved.symlink_metadata().map_err(|e| e.to_string())?;
        let directory = fs::File::open(&resolved).map_err(|e| e.to_string())?;
        let opened = directory.metadata().map_err(|e| e.to_string())?;
        if !before.is_dir() || (before.dev(), before.ino()) != (opened.dev(), opened.ino()) {
            return Err("private directory changed while opening".into());
        }
        directory
            .set_permissions(fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("chmod 0700 {} failed: {e}", resolved.display()))?;
    }
    #[cfg(not(unix))]
    let _ = resolved;
    Ok(())
}

fn ensure_key_file_slot(path: &Path) -> Result<bool, String> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(format!(
                    "key path must be a regular non-symlink file: {}",
                    path.display()
                ));
            }
            Ok(true)
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("stat key file {} failed: {e}", path.display())),
    }
}

// Keep the lock file in place so every initializer locks the same inode.
fn open_init_lock(keys: &Path) -> io::Result<fs::File> {
    let path = keys.join(".init.lock");
    let mut options = fs::File::options();
    options.read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.custom_flags(0x0020_0000);
    }
    let file = match options.create_new(true).open(&path) {
        Ok(file) => file,
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {
            if !path.symlink_metadata()?.is_file() {
                return Err(io::Error::other(
                    "expected regular initialization lock file",
                ));
            }
            options.create_new(false).open(&path)?
        }
        Err(e) => return Err(e),
    };
    file.lock()?;
    let current = path.symlink_metadata()?;
    let opened = file.metadata()?;
    if !current.is_file() || opened.file_type().is_symlink() || !opened.is_file() {
        return Err(io::Error::other("initialization lock changed"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (opened.dev(), opened.ino()) != (current.dev(), current.ino())
            || opened.nlink() != 1
            || opened.mode() & 0o077 != 0
        {
            return Err(io::Error::other(
                "expected private, single-link initialization lock file",
            ));
        }
    }
    Ok(file)
}

fn initialization_lock(paths: &VaultPaths) -> Result<fs::File, String> {
    open_init_lock(&paths.keys_dir).map_err(|e| format!("lock archive initialization: {e}"))
}

fn has_indexed_cases(paths: &VaultPaths) -> Result<bool, String> {
    if !paths.index_db.try_exists().map_err(|e| e.to_string())? {
        return Ok(false);
    }
    SqliteIndex::open_readonly(&paths.index_db)
        .and_then(|index| index.stats())
        .map(|stats| stats.total_cases > 0)
        .map_err(|e| e.to_string())
}

enum InitKeyState {
    BothPresent,
    FreshNeitherPresent,
    MissingKey(&'static str),
}

impl InitKeyState {
    fn classify(sanitized_exists: bool, raw_exists: bool, has_vault_state: bool) -> Self {
        match (sanitized_exists, raw_exists, has_vault_state) {
            (true, true, _) => Self::BothPresent,
            (false, false, false) => Self::FreshNeitherPresent,
            (false, _, _) => Self::MissingKey("sanitized"),
            (true, false, _) => Self::MissingKey("raw"),
        }
    }
}

fn local_recipients(paths: &VaultPaths, registered: bool) -> Result<VaultMeta, String> {
    let _guard = initialization_lock(paths)?;
    // A disconnected or half-initialized key is never a request to create a different identity.
    let sanitized_exists = ensure_key_file_slot(&paths.sanitized_key)?;
    let raw_exists = ensure_key_file_slot(&paths.raw_key)?;
    let has_vault_state =
        (!sanitized_exists && !raw_exists) && (registered || has_indexed_cases(paths)?);
    let (san_keys, raw_keys) =
        match InitKeyState::classify(sanitized_exists, raw_exists, has_vault_state) {
            InitKeyState::BothPresent => (
                AgeSanitizedKeyRing::load_file(&paths.sanitized_key).map_err(|e| e.to_string())?,
                AgeRawKeyRing::load_file(&paths.raw_key).map_err(|e| e.to_string())?,
            ),
            InitKeyState::FreshNeitherPresent => {
                let san_keys = AgeSanitizedKeyRing::generate();
                san_keys
                    .save_file_0600(&paths.sanitized_key)
                    .map_err(|e| e.to_string())?;
                let raw_keys = AgeRawKeyRing::generate();
                if let Err(e) = raw_keys.save_file_0600(&paths.raw_key) {
                    let _ = fs::remove_file(&paths.sanitized_key);
                    return Err(e.to_string());
                }
                (san_keys, raw_keys)
            }
            InitKeyState::MissingKey(role) => {
                return Err(format!(
                    "missing keys/{role}.agekey for an existing vault. Restore the original key."
                ));
            }
        };

    if san_keys.recipient_string() == raw_keys.recipient_string() {
        return Err("split-key violation: sanitized and raw keys must be distinct".to_owned());
    }

    Ok(VaultMeta {
        format_version: "0.2".to_owned(),
        hash_algorithm: "blake3".to_owned(),
        raw_recipient: raw_keys.recipient_string(),
        sanitized_recipient: san_keys.recipient_string(),
    })
}

/// Create or reopen the vault, refusing mismatched or missing registered keys.
pub async fn ensure_vault_initialized(paths: &VaultPaths) -> Result<VaultMeta, String> {
    initialize(paths).await.map_err(|(_, msg)| msg)
}

pub(crate) async fn initialize(paths: &VaultPaths) -> CommandResult<VaultMeta> {
    paths.checked_root().map_err(invalid_argument)?;
    let vault = Backend::initialize(paths)?;
    initialize_with(paths, &vault).await.map_err(failure)
}

async fn initialize_with(paths: &VaultPaths, vault: &Backend) -> Result<VaultMeta, String> {
    let existing = match vault.get_vault_meta().await {
        Ok(meta) => Some(meta),
        Err(VaultError::NotFound(_)) => None,
        Err(other) => return Err(format!("read vault.meta.json failed: {other}")),
    };
    for dir in [
        &paths.root,
        &paths.staging_dir,
        &paths.cache_dir,
        &paths.keys_dir,
    ] {
        ensure_private_dir(dir)?;
    }

    let expected = local_recipients(paths, existing.is_some())?;
    let meta = if let Some(meta) = existing {
        meta
    } else {
        match vault.initialize_vault_meta(&expected).await {
            Ok(()) | Err(VaultError::Conflict(_)) => {}
            Err(e) => return Err(format!("initialize vault.meta.json failed: {e}")),
        }
        vault
            .get_vault_meta()
            .await
            .map_err(|e| format!("read vault.meta.json failed: {e}"))?
    };
    if meta != expected {
        return Err(
            "vault.meta.json format or recipients do not match local split-key files".to_owned(),
        );
    }
    // Serialize the initial WAL setup separately so network waits never hold the local lock.
    let _guard = initialization_lock(paths)?;
    SqliteIndex::open(&paths.index_db).map_err(|e| e.to_string())?;
    SecureCache::new(paths.cache_dir.clone(), DEFAULT_CACHE_MAX_BYTES)
        .map_err(|e| e.to_string())?;
    Ok(meta)
}
