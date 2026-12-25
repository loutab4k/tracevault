mod paths;

use std::path::PathBuf;

use bytes::Bytes;
use clap::Args;
use tv_adapters::hash::sha256_digest;
use tv_index::directory::{MissingDirectory, checked_directory};
use tv_index::{IndexedRevisionRecord, SqliteIndex};
use tv_spec::{ArtifactState, CaseId, HexDigest64};
use tv_vault::{
    AgeSanitizedKeyRing, LocalFsVault, ReplicationReport, SanitizedKeyRing, VaultBackend,
    VaultError, replicate_revision_opaque,
};

use self::paths::{prepare_destination, separate_destination};
use super::revision::{existing_index, indexed_revision};
use super::{CommandResult, failure, invalid_argument, json_output, open_primary};
use crate::backend::{Backend, TokenSource, http_backend};
use crate::paths::VaultPaths;

/// Destination for a verified encrypted copy.
#[derive(Debug, Args)]
pub struct SecondaryArgs {
    /// Copy ciphertext into a separate local vault.
    #[arg(long, value_name = "PATH", conflicts_with = "secondary_url")]
    pub secondary_dir: Option<PathBuf>,
    /// Copy ciphertext to a separate tracevaultd endpoint.
    #[arg(long, value_name = "URL")]
    pub secondary_url: Option<String>,
    /// Read the secondary token from this environment variable.
    #[arg(
        long,
        value_name = "VAR",
        requires = "secondary_url",
        conflicts_with = "secondary_token_file"
    )]
    pub secondary_token_env: Option<String>,
    /// Read the secondary token from a private file.
    #[arg(long, value_name = "PATH", requires = "secondary_url")]
    pub secondary_token_file: Option<PathBuf>,
    /// Label the independent destination in the verification report.
    #[arg(long, default_value = "secondary", value_name = "ID")]
    pub secondary_backend_id: String,
}

/// One verified revision and its independent destination.
#[derive(Debug, Args)]
pub struct ReplicateArgs {
    /// Case whose encrypted files should be copied.
    pub case_id: String,
    /// Select a revision number (default: latest).
    #[arg(long, value_name = "N")]
    pub revision: Option<u32>,
    #[command(flatten)]
    pub secondary: SecondaryArgs,
}

enum SecondaryTarget {
    LocalDir(PathBuf),
    RemoteHttp { url: String, token: TokenSource },
}

impl SecondaryArgs {
    pub(super) fn selected(&self) -> bool {
        self.secondary_dir.is_some() || self.secondary_url.is_some()
    }

    fn target(&self) -> CommandResult<SecondaryTarget> {
        match (&self.secondary_dir, &self.secondary_url) {
            (Some(dir), None) => Ok(SecondaryTarget::LocalDir(dir.clone())),
            (None, Some(url)) => {
                if self.secondary_token_env.is_none() && self.secondary_token_file.is_none() {
                    return Err(invalid_argument(
                        "--secondary-url requires --secondary-token-env or --secondary-token-file",
                    ));
                }
                let token = TokenSource::resolve(
                    self.secondary_token_env.as_deref(),
                    self.secondary_token_file.as_deref(),
                )
                .map_err(invalid_argument)?;
                Ok(SecondaryTarget::RemoteHttp {
                    url: url.clone(),
                    token,
                })
            }
            (Some(_), Some(_)) => Err(invalid_argument(
                "specify --secondary-dir or --secondary-url, not both",
            )),
            (None, None) => Err(invalid_argument(
                "specify --secondary-dir or --secondary-url",
            )),
        }
    }

    pub(super) fn validate(&self) -> CommandResult<()> {
        let id = self.secondary_backend_id.trim();
        if id.is_empty() || id == "primary" || id.chars().any(char::is_control) {
            return Err(invalid_argument(
                "--secondary-backend-id must be nonempty and distinct from primary",
            ));
        }
        self.target()?;
        Ok(())
    }

    fn open(&self, primary: &Backend) -> CommandResult<Backend> {
        let id = self.secondary_backend_id.trim();
        match self.target()? {
            SecondaryTarget::RemoteHttp { url, token } => http_backend(&url, &token, id),
            SecondaryTarget::LocalDir(path) => {
                let dest = if let Some(source) = primary.local_root() {
                    separate_destination(source, &path)?
                } else {
                    checked_directory(&path, MissingDirectory::Allow).map_err(invalid_argument)?
                };
                let vault = LocalFsVault::open_or_create(prepare_destination(&dest)?)
                    .map_err(replication_error)?;
                Ok(Backend::new(vault.with_backend_id(id)))
            }
        }
    }
}

// Pin the exact manifest that the opaque copier consumes to the verified SQLite row.
struct ManifestKey<'a> {
    keys: &'a AgeSanitizedKeyRing,
    digest: &'a HexDigest64,
}

impl SanitizedKeyRing for ManifestKey<'_> {
    fn recipient_string(&self) -> String {
        self.keys.recipient_string()
    }
    fn encrypt_sanitized(&self, _: &[u8]) -> Result<Bytes, VaultError> {
        Err(VaultError::KeyDomainViolation("replication is read-only"))
    }
    fn decrypt_sanitized(&self, ciphertext: &[u8]) -> Result<Bytes, VaultError> {
        let bytes = self.keys.decrypt_sanitized(ciphertext)?;
        if sha256_digest(&bytes)? != *self.digest {
            return Err(VaultError::Backend(
                "vault ref manifest sha256 mismatch".into(),
            ));
        }
        Ok(bytes)
    }
}

fn replication_error(error: VaultError) -> (u8, String) {
    match &error {
        VaultError::Conflict(reason) if reason == "secondary vault metadata differs" => {
            failure("secondary vault format or recipients do not match primary")
        }
        VaultError::Conflict(reason)
            if reason == "replication endpoints coincide"
                || reason == "vault directories overlap" =>
        {
            invalid_argument(error)
        }
        VaultError::Backend(reason)
            if reason.contains("symlink") || reason.contains("hard-linked") =>
        {
            invalid_argument(error)
        }
        _ => failure(error),
    }
}

pub(super) async fn replicate(
    paths: &VaultPaths,
    index: &SqliteIndex,
    record: &IndexedRevisionRecord,
    args: &SecondaryArgs,
) -> CommandResult<ReplicationReport> {
    if !record.state.is_replicable() {
        return Err(failure(format!(
            "refusing replication from revision state {}",
            record.state.as_str()
        )));
    }
    let (primary, keys) = open_primary(paths)?;
    let secondary = args.open(&primary)?;
    let key = ManifestKey {
        keys: &keys,
        digest: &record.manifest_sha256,
    };
    let outcome = replicate_revision_opaque(
        &primary,
        &secondary,
        &key,
        &record.case_id,
        record.revision,
        &args.secondary_backend_id,
    )
    .await
    .map_err(replication_error)?;
    index
        .complete_secondary_replication(&record.case_id, record.revision, &outcome.proof)
        .map_err(failure)?;
    Ok(outcome.report)
}

pub(super) async fn run(paths: &VaultPaths, args: &ReplicateArgs, as_json: bool) -> CommandResult {
    args.secondary.validate()?;
    let id = CaseId::parse(&args.case_id).map_err(invalid_argument)?;
    let index = existing_index(paths)?;
    let record = indexed_revision(&index, &id, args.revision)?;
    let report = replicate(paths, &index, &record, &args.secondary).await?;
    if as_json {
        let mut output = serde_json::to_value(&report).map_err(failure)?;
        output["state"] = ArtifactState::ReplicatedSecondary.as_str().into();
        return json_output(&output);
    }
    Ok(format!(
        "Replicated {} rev-{} to {} ({} copied, {} deduplicated, {} verified)",
        report.case_id,
        report.revision,
        report.secondary_backend_id,
        report.replicated_objects,
        report.deduplicated_objects,
        report.verified_objects
    ))
}
