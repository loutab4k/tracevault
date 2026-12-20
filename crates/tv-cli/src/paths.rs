mod initialization;

use std::env;
use std::fs;
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};

use crate::backend::VaultOptions;
pub use initialization::ensure_vault_initialized;
pub(crate) use initialization::initialize;
use tv_index::directory::{MissingDirectory, checked_directory};
use tv_spec::ArchivePolicy;

/// Local archive paths and the active primary storage selection.
#[derive(Debug, Clone)]
pub struct VaultPaths {
    pub(crate) options: VaultOptions,
    pub(crate) explicit_vault_dir: bool,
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

pub(crate) fn read_regular_text(
    path: &Path,
    label: &str,
    private: bool,
) -> Result<Option<String>, String> {
    if private && let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        checked_directory(parent, MissingDirectory::Allow)
            .map_err(|e| format!("invalid {label} parent: {e}"))?;
    }
    let metadata = match path.symlink_metadata() {
        Ok(meta) if meta.is_file() => meta,
        Ok(_) => return Err(format!("{label} must be a regular non-symlink file")),
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("stat {label} failed: {e}")),
    };
    let file = fs::File::open(path).map_err(|e| format!("open {label} failed: {e}"))?;
    let actual = file
        .metadata()
        .map_err(|e| format!("stat opened {label} failed: {e}"))?;
    if !actual.is_file() || metadata.file_type() != actual.file_type() {
        return Err(format!("{label} changed while opening"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (metadata.dev(), metadata.ino()) != (actual.dev(), actual.ino()) {
            return Err(format!("{label} changed while opening"));
        }
        if private && (actual.nlink() != 1 || actual.mode() & 0o077 != 0) {
            return Err(format!(
                "{label} must be a private, single-link file (0600)"
            ));
        }
    }
    let limit = if private { 64 * 1024 } else { 1024 * 1024 };
    let mut text = String::new();
    file.take(limit + 1)
        .read_to_string(&mut text)
        .map_err(|e| format!("read {label} failed: {e}"))?;
    if text.len() as u64 > limit {
        return Err(format!("{label} exceeds {limit} bytes"));
    }
    Ok(Some(text))
}

pub(crate) fn toml_diagnostic(label: &str, raw: &str, error: &toml::de::Error) -> String {
    let location = error
        .span()
        .and_then(|span| raw.get(..span.start))
        .map(|prefix| {
            let line = prefix.lines().count().max(1) + usize::from(prefix.ends_with('\n'));
            let column = prefix
                .rsplit('\n')
                .next()
                .map_or(1, |s| s.chars().count() + 1);
            format!(" at line {line}, column {column}")
        })
        .unwrap_or_default();
    // TOML's Display includes the source line and serde can quote input values in message().
    let message = error.message();
    let reason = if message.starts_with("invalid type") {
        message
            .rsplit_once(", expected ")
            .map_or("invalid field type".to_owned(), |(_, expected)| {
                format!("invalid field type, expected {expected}")
            })
    } else if message.starts_with("unknown field") {
        "unknown field".into()
    } else if message.starts_with("unknown variant") {
        "unrecognized value for this field".into()
    } else if message.starts_with("duplicate") {
        "duplicate key or table".into()
    } else if message.contains("unsupported schema_version") {
        "unsupported schema_version, expected 0.1 or 0.2".into()
    } else if message.contains("vault_only")
        || message.contains("entries must be non-empty")
        || message.starts_with("missing field")
    {
        message.to_owned()
    } else {
        message
            .split(['\n', '\r', '\x60', '\'', '"'])
            .next()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("TOML parse error")
            .trim()
            .to_owned()
    };
    format!("invalid {label}{location}: {reason}. Check TOML syntax and fields")
}

fn read_regular_policy_file(path: &Path, label: &str) -> Result<Option<ArchivePolicy>, String> {
    let Some(raw) = read_regular_text(path, label, false)? else {
        return Ok(None);
    };
    toml::from_str::<ArchivePolicy>(&raw)
        .map(Some)
        .map_err(|error| toml_diagnostic(label, &raw, &error))
}

impl VaultPaths {
    /// Resolve explicit paths before environment overrides and platform defaults.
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
            options: VaultOptions::default(),
            explicit_vault_dir: override_vault_dir.is_some(),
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

    pub(crate) fn checked_root(&self) -> Result<PathBuf, String> {
        let root = checked_directory(&self.root, MissingDirectory::Allow)
            .map_err(|e| format!("invalid vault home: {e}"))?;
        if root.parent().is_none() {
            return Err("vault home must be a dedicated directory".into());
        }
        Ok(root)
    }

    /// Read and validate an optional user policy, without echoing its contents.
    pub fn load_policy(&self) -> Result<Option<ArchivePolicy>, String> {
        read_regular_policy_file(&self.policy_file, "policy.toml")
    }
}

/// Find the nearest archive policy up to the repository boundary.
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

/// Home directory used for default session and archive locations.
#[must_use]
pub fn default_home_dir() -> PathBuf {
    env::var_os("HOME").map_or_else(|| PathBuf::from("."), PathBuf::from)
}

/// Default T3 Code state database.
#[must_use]
pub fn default_t3_db() -> PathBuf {
    default_home_dir().join(".t3/userdata/statev2.sqlite")
}

/// Default Codex state and rollout directory.
#[must_use]
pub fn default_codex_dir() -> PathBuf {
    default_home_dir().join(".codex")
}

/// Default Claude Code project logs.
#[must_use]
pub fn default_claude_dir() -> PathBuf {
    default_home_dir().join(".claude/projects")
}

/// Default `OpenCode` session database.
#[must_use]
pub fn default_opencode_db() -> PathBuf {
    default_home_dir().join(".local/share/opencode/opencode.db")
}

/// Default Gemini CLI project directory containing chat recordings.
#[must_use]
pub fn default_gemini_dir() -> PathBuf {
    default_home_dir().join(".gemini/tmp")
}

/// Default Zed agent thread database for the current platform.
#[must_use]
pub fn default_zed_db() -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        default_home_dir().join("Library/Application Support/Zed/threads/threads.db")
    }
    #[cfg(not(target_os = "macos"))]
    {
        env::var_os("XDG_DATA_HOME")
            .filter(|dir| !dir.is_empty())
            .map(PathBuf::from)
            .filter(|dir| dir.is_absolute())
            .unwrap_or_else(|| default_home_dir().join(".local/share"))
            .join("zed/threads/threads.db")
    }
}
