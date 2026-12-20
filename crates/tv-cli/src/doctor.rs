use std::fs;
use std::path::Path;

use serde::Serialize;
use tv_index::SqliteIndex;
use tv_index::directory::{MissingDirectory, checked_directory};
use tv_vault::{AgeRawKeyRing, AgeSanitizedKeyRing, SanitizedVaultReader};

use crate::backend::Backend;
use crate::commands::SourcePaths;
use crate::paths::VaultPaths;

/// One named health check without credential material.
#[derive(Debug, Clone, Serialize)]
pub struct DoctorCheck {
    pub name: &'static str,
    pub ok: bool,
    pub detail: String,
}

/// Health of the local archive, key binding and detected adapters.
#[derive(Debug, Clone, Serialize)]
pub struct DoctorReport {
    pub healthy: bool,
    pub checks: Vec<DoctorCheck>,
}

fn check_dir_private(name: &'static str, path: &Path) -> DoctorCheck {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return DoctorCheck {
            name,
            ok: false,
            detail: format!("missing: {}", path.display()),
        };
    };
    if !meta.is_dir() || checked_directory(path, MissingDirectory::Reject).is_err() {
        return DoctorCheck {
            name,
            ok: false,
            detail: format!("not a non-symlink directory: {}", path.display()),
        };
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return DoctorCheck {
                name,
                ok: false,
                detail: format!("mode {mode:04o} too broad (expected 0700)"),
            };
        }
        DoctorCheck {
            name,
            ok: true,
            detail: format!("mode {mode:04o} ok"),
        }
    }
    #[cfg(not(unix))]
    {
        DoctorCheck {
            name,
            ok: true,
            detail: "present".to_owned(),
        }
    }
}

fn check_private_file_stat(name: &'static str, path: &Path, ok_suffix: &str) -> DoctorCheck {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return DoctorCheck {
            name,
            ok: false,
            detail: format!("missing: {}", path.display()),
        };
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return DoctorCheck {
            name,
            ok: false,
            detail: "must be a regular non-symlink file".to_owned(),
        };
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return DoctorCheck {
                name,
                ok: false,
                detail: format!("mode {mode:04o} too broad (expected 0600)"),
            };
        }
        DoctorCheck {
            name,
            ok: true,
            detail: format!("mode {mode:04o} {ok_suffix}"),
        }
    }
    #[cfg(not(unix))]
    {
        DoctorCheck {
            name,
            ok: true,
            detail: format!("present ({ok_suffix})"),
        }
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
    DoctorCheck {
        name: "local_sources_detected",
        ok,
        detail: if sources.is_empty() {
            "none detected".into()
        } else {
            sources.join(", ")
        },
    }
}

fn check_sqlite_index(paths: &VaultPaths, index_stat_ok: bool) -> DoctorCheck {
    if !index_stat_ok {
        return DoctorCheck {
            name: "sqlite_index",
            ok: false,
            detail: "skipped: index_db_perms check failed".to_owned(),
        };
    }
    match SqliteIndex::open_readonly(&paths.index_db) {
        Ok(idx) => match (idx.integrity_check(), idx.stats()) {
            (Ok(true), Ok(stats)) => DoctorCheck {
                name: "sqlite_index",
                ok: true,
                detail: format!(
                    "integrity_check=ok (cases={}, searchable={}, vault_only={}, verified_revs={})",
                    stats.total_cases,
                    stats.searchable_cases,
                    stats.vault_only_cases,
                    stats.verified_revisions
                ),
            },
            (Ok(false), _) => DoctorCheck {
                name: "sqlite_index",
                ok: false,
                detail: "PRAGMA integrity_check failed".to_owned(),
            },
            (Err(e), _) | (_, Err(e)) => DoctorCheck {
                name: "sqlite_index",
                ok: false,
                detail: e.to_string(),
            },
        },
        Err(e) => DoctorCheck {
            name: "sqlite_index",
            ok: false,
            detail: e.to_string(),
        },
    }
}

fn check(name: &'static str, result: Result<String, String>) -> DoctorCheck {
    let ok = result.is_ok();
    DoctorCheck {
        name,
        ok,
        detail: result.unwrap_or_else(|message| message),
    }
}

async fn check_binding(paths: &VaultPaths, ready: bool) -> Result<String, String> {
    if !ready {
        return Err("skipped because key or vault path checks failed".into());
    }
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
    let Some(policy) = paths.load_policy()? else {
        return Ok("no policy.toml, using defaults".into());
    };
    tv_redact::RedactionEngine::new(policy.redact_extra_patterns())
        .map_err(|_| "invalid custom policy redaction pattern")?;
    tv_adapters::validate_exclude_patterns(policy.exclude_paths()).map_err(|e| e.to_string())?;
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
        check("split_key_cas_vault", check_binding(paths, ready).await),
        check("policy", check_policy(paths)),
        check_local_sources(inputs),
    ];
    let healthy = checks.iter().all(|c| c.ok);
    DoctorReport { healthy, checks }
}
