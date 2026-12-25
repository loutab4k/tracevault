use std::{
    env,
    net::{Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
};

use secrecy::SecretString;

use crate::{DaemonError, auth::load_token_file};

pub const DEFAULT_BIND: SocketAddr =
    SocketAddr::V4(std::net::SocketAddrV4::new(Ipv4Addr::LOCALHOST, 8787));
pub const DEFAULT_SECONDARY_ID: &str = "secondary";

/// Explicit credential mode for `/v1/*` and `/mcp`.
#[derive(Debug, Clone)]
pub enum DaemonAuthMode {
    /// Combined legacy bearer token accepted on both `/v1/*` and `/mcp`.
    Legacy(SecretString),
    /// Distinct optional bearer tokens scoped to `/v1/*` and `/mcp`.
    Scoped {
        write: Option<SecretString>,
        mcp_read: Option<SecretString>,
    },
}

#[derive(Debug, Clone)]
pub struct DaemonConfig {
    pub bind: SocketAddr,
    pub vault_home: PathBuf,
    pub vault_dir: PathBuf,
    pub index_db: PathBuf,
    pub cache_dir: PathBuf,
    pub sanitized_key: PathBuf,
    pub secondary_dir: Option<PathBuf>,
    pub secondary_backend_id: String,
    pub auth: DaemonAuthMode,
    pub max_object_bytes: usize,
}

impl DaemonConfig {
    pub(crate) fn scoped(&self) -> bool {
        matches!(self.auth, DaemonAuthMode::Scoped { .. })
    }

    pub(crate) fn with_auth(vault_home: PathBuf, auth: DaemonAuthMode) -> Self {
        Self {
            bind: DEFAULT_BIND,
            vault_dir: vault_home.join("vault"),
            index_db: vault_home.join("index.sqlite"),
            cache_dir: vault_home.join("cache"),
            sanitized_key: vault_home.join("keys").join("sanitized.agekey"),
            vault_home,
            secondary_dir: None,
            secondary_backend_id: DEFAULT_SECONDARY_ID.to_owned(),
            auth,
            max_object_bytes: 256 * 1024 * 1024,
        }
    }

    /// Use the combined legacy token with default storage paths.
    #[must_use]
    pub fn new(vault_home: PathBuf, auth_token: SecretString) -> Self {
        Self::with_auth(vault_home, DaemonAuthMode::Legacy(auth_token))
    }

    /// Switch this configuration to explicit scoped bearer tokens.
    #[must_use]
    pub fn with_scoped_tokens(
        mut self,
        write: Option<SecretString>,
        mcp_read: Option<SecretString>,
    ) -> Self {
        self.auth = DaemonAuthMode::Scoped { write, mcp_read };
        self
    }
}

/// Server options used when the CLI runs without a subcommand.
#[derive(Debug, clap::Args)]
pub struct DaemonArgs {
    /// Listen on this IP address and port.
    #[arg(long, default_value_t = DEFAULT_BIND)]
    bind: SocketAddr,
    /// Base directory for the index, cache, sanitized key and default vault.
    #[arg(long, value_name = "PATH")]
    vault_home: Option<PathBuf>,
    /// Store primary ciphertext here instead of <vault-home>/vault.
    #[arg(long, value_name = "PATH")]
    vault_dir: Option<PathBuf>,
    /// Enable replication to this separate filesystem vault.
    #[arg(long, value_name = "PATH")]
    secondary_dir: Option<PathBuf>,
    /// Name the secondary backend in replication proofs.
    #[arg(long, default_value = DEFAULT_SECONDARY_ID)]
    secondary_backend_id: String,
    /// Read the legacy token for both /v1/* and /mcp from this environment variable.
    #[arg(long, value_name = "VAR", default_value = "TRACEVAULTD_TOKEN",
        conflicts_with_all = ["auth_token_file", "write_token_env", "write_token_file", "mcp_read_token_env", "mcp_read_token_file"])]
    auth_token_env: String,
    /// Read the legacy token for both /v1/* and /mcp from a private file.
    #[arg(long, value_name = "PATH", conflicts_with_all = ["write_token_env", "write_token_file", "mcp_read_token_env", "mcp_read_token_file"])]
    auth_token_file: Option<PathBuf>,
    /// Read a /v1/*-only token from this environment variable.
    #[arg(long, value_name = "VAR", conflicts_with = "write_token_file")]
    write_token_env: Option<String>,
    /// Read a /v1/*-only token from this private file.
    #[arg(long, value_name = "PATH")]
    write_token_file: Option<PathBuf>,
    /// Read a /mcp-only token from this environment variable.
    #[arg(long, value_name = "VAR", conflicts_with = "mcp_read_token_file")]
    mcp_read_token_env: Option<String>,
    /// Read a /mcp-only token from this private file.
    #[arg(long, value_name = "PATH")]
    mcp_read_token_file: Option<PathBuf>,
}

fn read_env(name: &str) -> Result<SecretString, DaemonError> {
    env::var(name)
        .map(SecretString::from)
        .map_err(|_| DaemonError::Token)
}

fn scoped_token(
    name: Option<&str>,
    path: Option<&Path>,
) -> Result<Option<SecretString>, DaemonError> {
    match (name, path) {
        (Some(name), None) => read_env(name).map(Some),
        (None, Some(path)) => load_token_file(path).map(Some),
        (None, None) => Ok(None),
        (Some(_), Some(_)) => Err(DaemonError::Token),
    }
}

impl DaemonArgs {
    /// Resolve paths and load only the credentials selected by the operator.
    pub fn into_config(self) -> Result<DaemonConfig, DaemonError> {
        let write = scoped_token(
            self.write_token_env.as_deref(),
            self.write_token_file.as_deref(),
        )?;
        let read = scoped_token(
            self.mcp_read_token_env.as_deref(),
            self.mcp_read_token_file.as_deref(),
        )?;
        let auth = if write.is_some() || read.is_some() {
            DaemonAuthMode::Scoped {
                write,
                mcp_read: read,
            }
        } else if let Some(path) = self.auth_token_file {
            DaemonAuthMode::Legacy(load_token_file(&path)?)
        } else {
            DaemonAuthMode::Legacy(read_env(&self.auth_token_env)?)
        };
        let home = self
            .vault_home
            .or_else(|| env::var_os("TRACEVAULT_HOME").map(PathBuf::from))
            .or_else(|| env::var_os("CASE_VAULT_HOME").map(PathBuf::from))
            .or_else(|| env::home_dir().map(|p| p.join(".local").join("share").join("tracevault")))
            .ok_or(DaemonError::Path)?;
        let mut cfg = DaemonConfig::with_auth(home, auth);
        cfg.bind = self.bind;
        if let Some(dir) = self.vault_dir {
            cfg.vault_dir = dir;
        }
        cfg.secondary_dir = self.secondary_dir;
        cfg.secondary_backend_id = self.secondary_backend_id;
        Ok(cfg)
    }
}
