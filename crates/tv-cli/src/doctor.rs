use std::fs;
use std::path::Path;

use serde::Serialize;
use tv_adapters::{SourceAdapter, discover_plugin_adapters};
use tv_index::SqliteIndex;
use tv_vault::{OpenDalVault, SanitizedVaultReader};

use crate::paths::{
    VaultPaths, default_claude_dir, default_codex_dir, default_opencode_db, default_t3_db,
};

#[derive(Debug, Clone, Serialize)]
pub struct DoctorCheck {
    pub name: &'static str,
    pub ok: bool,
    pub detail: String,
}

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
    if meta.file_type().is_symlink() || !meta.is_dir() {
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

fn check_local_sources() -> DoctorCheck {
    let mut detected_sources = Vec::new();
    if default_t3_db().exists() {
        detected_sources.push("t3".to_owned());
    }
    if default_codex_dir().join("state_5.sqlite").exists() {
        detected_sources.push("codex".to_owned());
    }
    if default_claude_dir().exists() {
        detected_sources.push("claude".to_owned());
    }
    if default_opencode_db().exists() {
        detected_sources.push("opencode".to_owned());
    }
    for plugin in discover_plugin_adapters() {
        detected_sources.push(format!("plugin:{}", plugin.source_name()));
    }
    DoctorCheck {
        name: "local_sources_detected",
        ok: true,
        detail: if detected_sources.is_empty() {
            "none detected".to_owned()
        } else {
            detected_sources.join(", ")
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

async fn check_split_key_vault(paths: &VaultPaths, vault_dir_ok: bool) -> DoctorCheck {
    if !vault_dir_ok {
        return DoctorCheck {
            name: "split_key_cas_vault",
            ok: false,
            detail: "skipped: vault_dir check failed".to_owned(),
        };
    }
    match OpenDalVault::fs_existing("primary", &paths.vault_dir) {
        Ok(vault) => match (vault.health_check().await, vault.get_vault_meta().await) {
            (Ok(h), Ok(meta)) => {
                let split_ok = !meta.raw_recipient.is_empty()
                    && !meta.sanitized_recipient.is_empty()
                    && meta.raw_recipient != meta.sanitized_recipient;
                DoctorCheck {
                    name: "split_key_cas_vault",
                    ok: h.reachable && split_ok,
                    detail: format!(
                        "{} (split_keys_distinct={split_ok}, format={})",
                        h.detail, meta.format_version
                    ),
                }
            }
            (Ok(h), Err(e)) => DoctorCheck {
                name: "split_key_cas_vault",
                ok: false,
                detail: format!("{}; meta unreadable: {e}", h.detail),
            },
            (Err(e), _) => DoctorCheck {
                name: "split_key_cas_vault",
                ok: false,
                detail: e.to_string(),
            },
        },
        Err(e) => DoctorCheck {
            name: "split_key_cas_vault",
            ok: false,
            detail: e.to_string(),
        },
    }
}

pub async fn run_doctor(paths: &VaultPaths) -> DoctorReport {
    let vault_dir_check = check_dir_private("vault_dir", &paths.vault_dir);
    let vault_dir_ok = vault_dir_check.ok;
    let index_perm_check = check_private_file_stat("index_db_perms", &paths.index_db, "ok");
    let index_stat_ok = index_perm_check.ok;
    let mut checks = vec![
        check_dir_private("vault_home_dir", &paths.root),
        check_dir_private("keys_dir", &paths.keys_dir),
        check_dir_private("staging_dir", &paths.staging_dir),
        vault_dir_check,
        check_dir_private("cache_dir", &paths.cache_dir),
        index_perm_check,
        check_private_file_stat(
            "sanitized_key_perms",
            &paths.sanitized_key,
            "(stat-only, secret unread)",
        ),
        check_private_file_stat(
            "raw_key_perms",
            &paths.raw_key,
            "(stat-only, secret unread)",
        ),
    ];

    checks.push(check_sqlite_index(paths, index_stat_ok));
    checks.push(check_split_key_vault(paths, vault_dir_ok).await);
    checks.push(check_local_sources());

    let healthy = checks.iter().all(|c| c.ok);
    DoctorReport { healthy, checks }
}
