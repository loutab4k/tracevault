use std::fs;
use std::path::Path;

use serde::Serialize;
use tv_index::SqliteIndex;
use tv_index::directory::{MissingDirectory, checked_directory};
use tv_vault::{AgeRawKeyRing, AgeSanitizedKeyRing, SanitizedVaultReader};

use crate::backend::Backend;
use crate::commands::SourcePaths;
use crate::paths::VaultPaths;

/// Outcome of a single health check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Pass,
    Fail,
    Skip,
}

/// One named health check without credential material.
#[derive(Debug, Clone, Serialize)]
pub struct DoctorCheck {
    pub name: &'static str,
    pub ok: bool,
    pub status: CheckStatus,
    pub detail: String,
}

impl DoctorCheck {
    fn new(name: &'static str, status: CheckStatus, detail: impl Into<String>) -> Self {
        Self {
            name,
            ok: matches!(status, CheckStatus::Pass),
            status,
            detail: detail.into(),
        }
    }
}

/// Health of the local archive, key binding and detected adapters.
#[derive(Debug, Clone, Serialize)]
pub struct DoctorReport {
    pub healthy: bool,
    pub checks: Vec<DoctorCheck>,
}

fn check_dir_private(name: &'static str, path: &Path) -> DoctorCheck {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return DoctorCheck::new(
            name,
            CheckStatus::Fail,
            format!("missing: {}", path.display()),
        );
    };
    if !meta.is_dir() || checked_directory(path, MissingDirectory::Reject).is_err() {
        return DoctorCheck::new(
            name,
            CheckStatus::Fail,
            format!("not a non-symlink directory: {}", path.display()),
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return DoctorCheck::new(
                name,
                CheckStatus::Fail,
                format!("mode {mode:04o} too broad (expected 0700)"),
            );
        }
        DoctorCheck::new(name, CheckStatus::Pass, format!("mode {mode:04o} ok"))
    }
    #[cfg(not(unix))]
    {
        DoctorCheck::new(name, CheckStatus::Pass, "present")
    }
}

fn check_private_file_stat(name: &'static str, path: &Path, ok_suffix: &str) -> DoctorCheck {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return DoctorCheck::new(
            name,
            CheckStatus::Fail,
            format!("missing: {}", path.display()),
        );
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return DoctorCheck::new(
            name,
            CheckStatus::Fail,
            "must be a regular non-symlink file",
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return DoctorCheck::new(
                name,
                CheckStatus::Fail,
                format!("mode {mode:04o} too broad (expected 0600)"),
            );
        }
        DoctorCheck::new(
            name,
            CheckStatus::Pass,
            format!("mode {mode:04o} {ok_suffix}"),
        )
    }
    #[cfg(not(unix))]
    {
        DoctorCheck::new(name, CheckStatus::Pass, format!("present ({ok_suffix})"))
    }
}

fn check_local_sources(inputs: &SourcePaths) -> DoctorCheck {
    let mut sources = Vec::new();
    let mut ok = true;
    for adapter in inputs.adapters(None) {
        let name = adapter.source_name();
        let explicit = match name {
            "t3" => inputs.t3_db.is_some(),
            "codex" => inputs.codex_dir.is_some(),
            "claude" => inputs.claude_dir.is_some(),
            "opencode" => inputs.opencode_db.is_some(),
            "gemini-cli" => inputs.gemini_dir.is_some(),
            "zed" => inputs.zed_db.is_some(),
            _ => {
                // Health checks list installed plugins without executing third-party code.
                sources.push(format!("plugin:{name}"));
                continue;
            }
        };
        if explicit {
            match adapter.discover() {
                Ok(items) => sources.push(format!("{name} ({} sessions)", items.len())),
                Err(error) => {
                    ok = false;
                    sources.push(format!(
                        "{name} discovery failed: {}",
                        crate::commands::adapter_error(error)
                    ));
                }
            }
        } else {
            sources.push(name.to_owned());
        }
    }
    let status = if ok {
        CheckStatus::Pass
    } else {
        CheckStatus::Fail
    };
    DoctorCheck::new(
        "local_sources_detected",
        status,
        if sources.is_empty() {
            "none detected".into()
        } else {
            sources.join(", ")
        },
    )
}

fn check_sqlite_index(paths: &VaultPaths, index_stat_ok: bool) -> DoctorCheck {
    if !index_stat_ok {
        return DoctorCheck::new(
            "sqlite_index",
            CheckStatus::Skip,
            "skipped: index_db_perms check failed",
        );
    }
    match SqliteIndex::open_readonly(&paths.index_db) {
        Ok(idx) => match (idx.integrity_check(), idx.stats()) {
            (Ok(true), Ok(stats)) => DoctorCheck::new(
                "sqlite_index",
                CheckStatus::Pass,
                format!(
                    "integrity_check=ok (cases={}, searchable={}, vault_only={}, verified_revs={})",
                    stats.total_cases,
                    stats.searchable_cases,
                    stats.vault_only_cases,
                    stats.verified_revisions
                ),
            ),
            (Ok(false), _) => DoctorCheck::new(
                "sqlite_index",
                CheckStatus::Fail,
                "PRAGMA integrity_check failed",
            ),
            (Err(e), _) | (_, Err(e)) => {
                DoctorCheck::new("sqlite_index", CheckStatus::Fail, e.to_string())
            }
        },
        Err(e) => DoctorCheck::new("sqlite_index", CheckStatus::Fail, e.to_string()),
    }
}

fn check(name: &'static str, result: Result<String, String>) -> DoctorCheck {
    match result {
        Ok(detail) => DoctorCheck::new(name, CheckStatus::Pass, detail),
        Err(message) => DoctorCheck::new(name, CheckStatus::Fail, message),
    }
}

async fn check_binding(paths: &VaultPaths, ready: bool) -> DoctorCheck {
    if !ready {
        return DoctorCheck::new(
            "split_key_cas_vault",
            CheckStatus::Skip,
            "skipped because key or vault path checks failed",
        );
    }
    check("split_key_cas_vault", verify_binding(paths).await)
}

async fn verify_binding(paths: &VaultPaths) -> Result<String, String> {
    let sanitized = AgeSanitizedKeyRing::load_file(&paths.sanitized_key)
        .map_err(|_| "invalid keys/sanitized.agekey")?;
    let raw = AgeRawKeyRing::load_file(&paths.raw_key).map_err(|_| "invalid keys/raw.agekey")?;
    let vault = Backend::open(paths).map_err(|(_, msg)| msg)?;
    let meta = vault
        .get_vault_meta()
        .await
        .map_err(|_| "cannot read vault.meta.json")?;
    meta.validate()
        .map_err(|_| "invalid vault.meta.json format or split-key recipients")?;
    if meta.sanitized_recipient != sanitized.recipient_string() {
        return Err("keys/sanitized.agekey does not match vault.meta.json".into());
    }
    if meta.raw_recipient != raw.recipient_string() {
        return Err("keys/raw.agekey does not match vault.meta.json".into());
    }
    if meta.format_version != "0.2" || meta.hash_algorithm != "blake3" {
        return Err("unsupported vault format or hash algorithm".into());
    }
    Ok("both keys parse and match distinct public recipients in vault.meta.json".into())
}

fn check_policy(paths: &VaultPaths) -> Result<String, String> {
    if paths.load_validated_policy()?.is_none() {
        return Ok("no policy.toml, using defaults".into());
    }
    Ok("valid policy.toml".into())
}

/// Check the archive and list available adapters without opening native sessions.
pub async fn run_doctor(paths: &VaultPaths) -> DoctorReport {
    run_with_sources(paths, &SourcePaths::default()).await
}

pub(crate) async fn run_with_sources(paths: &VaultPaths, inputs: &SourcePaths) -> DoctorReport {
    let home = check_dir_private("vault_home_dir", &paths.root);
    let keys = check_dir_private("keys_dir", &paths.keys_dir);
    let vault = match paths.options.is_local(paths) {
        Ok(true) => check_dir_private("vault_dir", &paths.vault_dir),
        Ok(false) => check("vault_backend", Ok("remote backend configured".into())),
        Err((_, error)) => check("vault_backend", Err(error)),
    };
    let sanitized = check_private_file_stat("sanitized_key_perms", &paths.sanitized_key, "ok");
    let raw = check_private_file_stat("raw_key_perms", &paths.raw_key, "ok");
    let ready = home.ok && keys.ok && vault.ok && sanitized.ok && raw.ok;
    let index = check_private_file_stat("index_db_perms", &paths.index_db, "ok");
    let sqlite = check_sqlite_index(paths, index.ok && home.ok);
    let checks = vec![
        home,
        keys,
        check_dir_private("staging_dir", &paths.staging_dir),
        vault,
        check_dir_private("cache_dir", &paths.cache_dir),
        index,
        sanitized,
        raw,
        sqlite,
        check_binding(paths, ready).await,
        check("policy", check_policy(paths)),
        check_local_sources(inputs),
    ];
    let healthy = checks.iter().all(|c| c.ok);
    DoctorReport { healthy, checks }
}
