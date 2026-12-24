use std::path::Path;

use tv_spec::{CaseId, RevisionNumber};
use tv_vault::{
    AgeSanitizedKeyRing, LocalFsVault, ReplicationOutcome, SanitizedVaultReader, VaultError,
};

pub use tv_vault::{ReplicationReport, replicate_revision_opaque};

use crate::{
    DaemonError, OpaqueCasStore,
    paths::{checked_file, resolve_config_path},
};

pub(crate) fn secondary_id(id: &str) -> Result<&str, DaemonError> {
    let id = id.trim();
    if id.is_empty() || id == "primary" {
        return Err(DaemonError::Invalid);
    }
    Ok(id)
}

pub(crate) fn check_separation(primary: &Path, secondary: &Path) -> Result<(), DaemonError> {
    let overlap = if cfg!(windows) {
        let p = tv_spec::strip_verbatim_disk(primary.to_path_buf())
            .to_string_lossy()
            .replace('\\', "/")
            .to_ascii_lowercase();
        let s = tv_spec::strip_verbatim_disk(secondary.to_path_buf())
            .to_string_lossy()
            .replace('\\', "/")
            .to_ascii_lowercase();
        let p_path = Path::new(&p);
        let s_path = Path::new(&s);
        p_path.starts_with(s_path) || s_path.starts_with(p_path)
    } else {
        primary.starts_with(secondary) || secondary.starts_with(primary)
    };
    if overlap {
        return Err(DaemonError::Invalid);
    }
    Ok(())
}

pub(crate) fn open_secondary(
    primary: &Path,
    root: &Path,
    id: &str,
) -> Result<LocalFsVault, DaemonError> {
    // Resolve again after creating the primary on case-insensitive filesystems.
    check_separation(primary, &resolve_config_path(root)?)?;
    Ok(LocalFsVault::open_or_create(root)?.with_backend_id(id))
}

pub(crate) async fn replicate(
    primary: &OpaqueCasStore,
    secondary: &LocalFsVault,
    keys: &AgeSanitizedKeyRing,
    id: &CaseId,
    rev: RevisionNumber,
) -> Result<ReplicationOutcome, DaemonError> {
    let outcome = replicate_revision_opaque(
        &primary.vault,
        secondary,
        keys,
        id,
        rev,
        secondary.backend_id(),
    )
    .await;
    if matches!(outcome, Err(VaultError::Backend(_))) {
        // Both stores return the same error type for corrupt metadata.
        primary.get_vault_meta()?;
        if checked_file(&secondary.root().join("vault.meta.json"))?.is_some()
            && secondary.get_vault_meta().await.is_err()
        {
            return Err(DaemonError::Verification);
        }
        for directory in ["objects", "refs"] {
            if let Ok(meta) = secondary.root().join(directory).symlink_metadata()
                && !meta.is_dir()
            {
                return Err(DaemonError::Path);
            }
        }
    }
    Ok(outcome?)
}
