mod initialization;

use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};

use serde_json::json;

use crate::backend::VaultOptions;
pub use initialization::ensure_vault_initialized;
pub(crate) use initialization::{ensure_private_dir, initialize};
use tv_adapters::CompiledPolicyRules;
use tv_index::directory::{MissingDirectory, checked_directory};
use tv_spec::{ArchivePolicy, is_allowed_local_disk_path, strip_verbatim_disk};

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
    let mut open_opts = fs::OpenOptions::new();
    open_opts.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        open_opts.custom_flags(0x0020_0000);
    }
    let file = open_opts
        .open(path)
        .map_err(|e| format!("open {label} failed: {e}"))?;
    let actual = file
        .metadata()
        .map_err(|e| format!("stat opened {label} failed: {e}"))?;
    if actual.file_type().is_symlink()
        || !actual.is_file()
        || metadata.file_type() != actual.file_type()
    {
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
        || message.contains("policy rule")
        || message.contains("path_rules")
        || message.contains("allow_repos")
        || message.contains("allow_paths")
        || message.contains("unmatched_data_rights")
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
            .unwrap_or_else(|| {
                default_home_dir()
                    .join(".local")
                    .join("share")
                    .join("tracevault")
            });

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

    /// Read and fully validate user policy including all `repo_rules`, `path_rules`,
    /// redaction regexes, and `exclude_paths` globs.
    pub(crate) fn load_validated_policy(
        &self,
    ) -> Result<Option<(ArchivePolicy, CompiledPolicyRules)>, String> {
        let Some(policy) = self.load_policy()? else {
            return Ok(None);
        };
        let rules = CompiledPolicyRules::compile(&policy).map_err(|e| e.to_string())?;
        Ok(Some((policy, rules)))
    }

    /// Acquire a persistent non-blocking exclusive lock at `<vault_home>/sync.lock`.
    pub(crate) fn acquire_sync_lock(&self) -> Result<fs::File, (u8, String)> {
        let root = self.checked_root().map_err(|e| (2, e))?;
        ensure_private_dir(&root).map_err(|e| (1, e))?;
        let path = root.join("sync.lock");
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
                let meta = path
                    .symlink_metadata()
                    .map_err(|err| (1, format!("stat sync.lock failed: {err}")))?;
                if !meta.is_file() {
                    return Err((1, "sync.lock must be a regular non-symlink file".into()));
                }
                options
                    .create_new(false)
                    .open(&path)
                    .map_err(|err| (1, format!("open sync.lock failed: {err}")))?
            }
            Err(e) => return Err((1, format!("create sync.lock failed: {e}"))),
        };
        verify_private_lock_file(&path, &file)?;
        match file.try_lock() {
            Ok(()) => {}
            Err(fs::TryLockError::WouldBlock) => {
                return Err((
                    1,
                    "another tracevault sync is already running (lock held: sync.lock)".into(),
                ));
            }
            Err(fs::TryLockError::Error(e)) => {
                return Err((1, format!("lock sync.lock failed: {e}")));
            }
        }
        verify_private_lock_file(&path, &file)?;
        Ok(file)
    }
}

fn verify_private_lock_file(path: &Path, file: &fs::File) -> Result<(), (u8, String)> {
    let current = path
        .symlink_metadata()
        .map_err(|e| (1, format!("stat sync.lock failed: {e}")))?;
    let opened = file
        .metadata()
        .map_err(|e| (1, format!("stat opened sync.lock failed: {e}")))?;
    if !current.is_file() || opened.file_type().is_symlink() || !opened.is_file() {
        return Err((1, "sync.lock must be a regular non-symlink file".into()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if (opened.dev(), opened.ino()) != (current.dev(), current.ino())
            || opened.nlink() != 1
            || opened.permissions().mode() & 0o077 != 0
        {
            return Err((
                1,
                "sync.lock must be a private, single-link file (0600)".into(),
            ));
        }
    }
    Ok(())
}

pub(crate) fn merge_repo_policies(
    policies: &[ArchivePolicy],
) -> Result<Option<ArchivePolicy>, String> {
    if policies.is_empty() {
        return Ok(None);
    }
    let rights = policies
        .iter()
        .filter_map(ArchivePolicy::explicit_data_rights)
        .max();
    let sensitivity = policies
        .iter()
        .filter_map(ArchivePolicy::explicit_sensitivity)
        .max();
    let allow = policies
        .iter()
        .filter_map(ArchivePolicy::explicit_allow_export)
        .min();
    let extra: BTreeSet<_> = policies
        .iter()
        .flat_map(ArchivePolicy::redact_extra_patterns)
        .collect();
    let exclude: BTreeSet<_> = policies
        .iter()
        .flat_map(ArchivePolicy::exclude_paths)
        .collect();
    let mut merged = json!({
        "schema_version": tv_spec::POLICY_SCHEMA_VERSION,
        "data_rights": rights,
        "default_sensitivity": sensitivity,
        "redact_extra_patterns": extra,
        "exclude_paths": exclude,
    });
    let restricted = rights == Some(tv_spec::DataRights::ClientNda)
        || sensitivity == Some(tv_spec::Sensitivity::Secret);
    if let Some(grant) = allow.filter(|grant| !*grant || !restricted) {
        merged["allow_export"] = json!(grant);
    }
    serde_json::from_value(merged)
        .map(Some)
        .map_err(|e| e.to_string())
}

fn find_repo_policy_from(start: &Path) -> Result<Option<ArchivePolicy>, String> {
    let mut cur = start;
    for _ in 0..16 {
        let candidate = cur.join(".archive-policy.toml");
        if let Some(policy) = read_regular_policy_file(&candidate, ".archive-policy.toml")? {
            if !policy.repo_rules().is_empty()
                || !policy.path_rules().is_empty()
                || policy.explicit_unmatched_data_rights().is_some()
                || !policy.allow_repos().is_empty()
                || !policy.allow_paths().is_empty()
            {
                return Err(
                    "invalid .archive-policy.toml: repo_rules, path_rules, unmatched_data_rights, allow_repos, and allow_paths are only supported in vault policy.toml"
                        .to_owned(),
                );
            }
            return Ok(Some(policy));
        }
        if cur.join(".git").symlink_metadata().is_ok() {
            break;
        }
        let Some(parent) = cur.parent() else {
            break;
        };
        cur = parent;
    }
    Ok(None)
}

/// Find the nearest archive policy up to the repository boundary (checking both lexical and canonical paths).
pub fn load_repo_policy(cwd: Option<&Path>) -> Result<Option<ArchivePolicy>, String> {
    let Some(start) = cwd.filter(|p| is_allowed_local_disk_path(p)) else {
        return Ok(None);
    };
    let start_norm = strip_verbatim_disk(start.to_path_buf());
    let mut found = Vec::new();
    if let Some(policy) = find_repo_policy_from(&start_norm)? {
        found.push(policy);
    }
    if let Some(canonical) = tv_adapters::canonicalize_deepest_ancestor(start)
        && canonical != start_norm
        && let Some(policy) = find_repo_policy_from(&canonical)?
    {
        found.push(policy);
    }
    merge_repo_policies(&found)
}

/// Home directory used for default session and archive locations.
#[must_use]
pub fn default_home_dir() -> PathBuf {
    if let Some(home) = env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .filter(|p| is_allowed_local_disk_path(p))
    {
        return home;
    }
    #[cfg(windows)]
    if let Some(profile) = env::var_os("USERPROFILE")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .filter(|p| is_allowed_local_disk_path(p))
    {
        return profile;
    }
    PathBuf::from(".")
}

/// Default T3 Code state database.
#[must_use]
pub fn default_t3_db() -> PathBuf {
    default_home_dir()
        .join(".t3")
        .join("userdata")
        .join("statev2.sqlite")
}

/// Default Codex state and rollout directory.
#[must_use]
pub fn default_codex_dir() -> PathBuf {
    default_home_dir().join(".codex")
}

/// Default Claude Code project logs.
#[must_use]
pub fn default_claude_dir() -> PathBuf {
    default_home_dir().join(".claude").join("projects")
}

/// Default `OpenCode` session database.
#[must_use]
pub fn default_opencode_db() -> PathBuf {
    default_home_dir()
        .join(".local")
        .join("share")
        .join("opencode")
        .join("opencode.db")
}

/// Default Gemini CLI project directory containing chat recordings.
#[must_use]
pub fn default_gemini_dir() -> PathBuf {
    default_home_dir().join(".gemini").join("tmp")
}

/// Default Zed agent thread database for the current platform.
#[must_use]
pub fn default_zed_db() -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        default_home_dir()
            .join("Library")
            .join("Application Support")
            .join("Zed")
            .join("threads")
            .join("threads.db")
    }
    #[cfg(target_os = "windows")]
    {
        env::var_os("LOCALAPPDATA")
            .filter(|dir| !dir.is_empty())
            .map(PathBuf::from)
            .filter(|dir| is_allowed_local_disk_path(dir))
            .unwrap_or_else(|| default_home_dir().join("AppData").join("Local"))
            .join("Zed")
            .join("threads")
            .join("threads.db")
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        env::var_os("XDG_DATA_HOME")
            .filter(|dir| !dir.is_empty())
            .map(PathBuf::from)
            .filter(|dir| is_allowed_local_disk_path(dir))
            .unwrap_or_else(|| default_home_dir().join(".local").join("share"))
            .join("zed")
            .join("threads")
            .join("threads.db")
    }
}
