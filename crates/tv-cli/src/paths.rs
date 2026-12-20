use std::env;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use tv_index::{DEFAULT_CACHE_MAX_BYTES, SecureCache, SqliteIndex};
use tv_spec::ArchivePolicy;
use tv_vault::{
    AgeRawKeyRing, AgeSanitizedKeyRing, OpenDalVault, SanitizedVaultReader, VaultBackend,
    VaultError, VaultMeta,
};

#[derive(Debug, Clone)]
pub struct VaultPaths {
    pub root: PathBuf,
    pub index_db: PathBuf,
    pub staging_dir: PathBuf,
    pub cache_dir: PathBuf,
    pub vault_dir: PathBuf,
    pub keys_dir: PathBuf,
    pub sanitized_key: PathBuf,
    pub raw_key: PathBuf,
    pub policy_file: PathBuf,
}

fn read_regular_policy_file(path: &Path, label: &str) -> Result<Option<ArchivePolicy>, String> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("stat {label} failed: {e}")),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!("{label} must be a regular non-symlink file"));
    }
    let raw = fs::read_to_string(path).map_err(|e| format!("read {label} failed: {e}"))?;
    let parsed = ArchivePolicy::parse_toml(&raw)
        .map_err(|_| format!("invalid {label}: check TOML syntax and policy fields"))?;
    Ok(Some(parsed))
}

impl VaultPaths {
    #[must_use]
    pub fn resolve(override_home: Option<&Path>, override_vault_dir: Option<&Path>) -> Self {
        let root = override_home
            .map(Path::to_path_buf)
            .or_else(|| env::var_os("TRACEVAULT_HOME").map(PathBuf::from))
            .or_else(|| env::var_os("CASE_VAULT_HOME").map(PathBuf::from))
            .unwrap_or_else(|| default_home_dir().join(".local/share/tracevault"));

        let vault_dir = override_vault_dir.map_or_else(|| root.join("vault"), Path::to_path_buf);
        let keys_dir = root.join("keys");

        Self {
            index_db: root.join("index.sqlite"),
            staging_dir: root.join("staging"),
            cache_dir: root.join("cache"),
            sanitized_key: keys_dir.join("sanitized.agekey"),
            raw_key: keys_dir.join("raw.agekey"),
            policy_file: root.join("policy.toml"),
            root,
            vault_dir,
            keys_dir,
        }
    }

    pub fn load_policy(&self) -> Result<Option<ArchivePolicy>, String> {
        read_regular_policy_file(&self.policy_file, "policy.toml")
    }
}

pub fn load_repo_policy(cwd: Option<&Path>) -> Result<Option<ArchivePolicy>, String> {
    let Some(start) = cwd else {
        return Ok(None);
    };
    let mut cur = start;
    for _ in 0..16 {
        let candidate = cur.join(".archive-policy.toml");
        if let Some(policy) = read_regular_policy_file(&candidate, ".archive-policy.toml")? {
            return Ok(Some(policy));
        }
        if cur.join(".git").exists() {
            break;
        }
        let Some(parent) = cur.parent() else {
            break;
        };
        cur = parent;
    }
    Ok(None)
}

#[must_use]
pub fn default_home_dir() -> PathBuf {
    env::var_os("HOME").map_or_else(|| PathBuf::from("."), PathBuf::from)
}

#[must_use]
pub fn default_t3_db() -> PathBuf {
    default_home_dir().join(".t3/userdata/statev2.sqlite")
}

#[must_use]
pub fn default_codex_dir() -> PathBuf {
    default_home_dir().join(".codex")
}

#[must_use]
pub fn default_claude_dir() -> PathBuf {
    default_home_dir().join(".claude/projects")
}

#[must_use]
pub fn default_opencode_db() -> PathBuf {
    default_home_dir().join(".local/share/opencode/opencode.db")
}

#[cfg(unix)]
fn chmod_0700(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("chmod 0700 {} failed: {e}", path.display()))
}

#[cfg(not(unix))]
fn chmod_0700(_path: &Path) -> Result<(), String> {
    Ok(())
}

fn ensure_private_dir(dir: &Path) -> Result<(), String> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(format!(
                    "refusing non-directory or symlink at {}",
                    dir.display()
                ));
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {
            fs::create_dir_all(dir)
                .map_err(|err| format!("create dir {} failed: {err}", dir.display()))?;
            let meta = fs::symlink_metadata(dir)
                .map_err(|err| format!("stat dir {} failed: {err}", dir.display()))?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(format!(
                    "refusing non-directory or symlink at {}",
                    dir.display()
                ));
            }
        }
        Err(e) => return Err(format!("stat dir {} failed: {e}", dir.display())),
    }
    chmod_0700(dir)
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

pub async fn ensure_vault_initialized(paths: &VaultPaths) -> Result<VaultMeta, String> {
    for dir in [
        &paths.root,
        &paths.staging_dir,
        &paths.cache_dir,
        &paths.vault_dir,
        &paths.keys_dir,
    ] {
        ensure_private_dir(dir)?;
    }

    let san_keys = if ensure_key_file_slot(&paths.sanitized_key)? {
        AgeSanitizedKeyRing::load_file(&paths.sanitized_key).map_err(|e| e.to_string())?
    } else {
        let generated = AgeSanitizedKeyRing::generate();
        generated
            .save_file_0600(&paths.sanitized_key)
            .map_err(|e| e.to_string())?;
        generated
    };

    let raw_keys = if ensure_key_file_slot(&paths.raw_key)? {
        AgeRawKeyRing::load_file(&paths.raw_key).map_err(|e| e.to_string())?
    } else {
        let generated = AgeRawKeyRing::generate();
        generated
            .save_file_0600(&paths.raw_key)
            .map_err(|e| e.to_string())?;
        generated
    };

    if san_keys.recipient_string() == raw_keys.recipient_string() {
        return Err("split-key violation: sanitized and raw keys must be distinct".to_owned());
    }

    let _idx = SqliteIndex::open(&paths.index_db).map_err(|e| e.to_string())?;
    let _cache = SecureCache::new(paths.cache_dir.clone(), DEFAULT_CACHE_MAX_BYTES)
        .map_err(|e| e.to_string())?;

    let vault = OpenDalVault::fs("primary", paths.vault_dir.clone()).map_err(|e| e.to_string())?;
    let meta = match vault.get_vault_meta().await {
        Ok(existing) => {
            if existing.sanitized_recipient != san_keys.recipient_string()
                || existing.raw_recipient != raw_keys.recipient_string()
                || existing.sanitized_recipient == existing.raw_recipient
            {
                return Err(
                    "vault.meta.json recipients do not match local split-key files".to_owned(),
                );
            }
            existing
        }
        Err(VaultError::NotFound(_)) => {
            let fresh = VaultMeta {
                format_version: "0.2".to_owned(),
                hash_algorithm: "blake3".to_owned(),
                raw_recipient: raw_keys.recipient_string(),
                sanitized_recipient: san_keys.recipient_string(),
            };
            vault
                .put_vault_meta(&fresh)
                .await
                .map_err(|e| e.to_string())?;
            fresh
        }
        Err(other) => return Err(format!("read vault.meta.json failed: {other}")),
    };
    Ok(meta)
}
