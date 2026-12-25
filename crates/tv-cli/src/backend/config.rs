use std::env;
use std::path::{Path, PathBuf};

use clap::Args;
use serde::Deserialize;
use tv_vault::{BackendConfig, HttpVaultBackend, LocalFsVault, OpenDalVault};

use super::Backend;
use crate::commands::{CommandResult, failure, invalid_argument};
use crate::paths::{VaultPaths, read_regular_text, toml_diagnostic};

/// Optional HTTP connection and credential sources for the primary vault.
#[derive(Args, Clone, Default)]
pub struct VaultOptions {
    /// Connect to a tracevaultd HTTP(S) endpoint instead of local storage.
    #[arg(
        long = "vault-url",
        display_order = 902,
        global = true,
        value_name = "URL",
        conflicts_with = "vault_dir"
    )]
    url: Option<String>,
    /// Read the primary bearer token from this environment variable.
    #[arg(
        long,
        global = true,
        value_name = "VAR",
        display_order = 903,
        conflicts_with = "vault_token_file"
    )]
    vault_token_env: Option<String>,
    /// Read the primary bearer token from a private file.
    #[arg(long, global = true, value_name = "PATH", display_order = 904)]
    vault_token_file: Option<PathBuf>,
}

impl std::fmt::Debug for VaultOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultOptions").finish_non_exhaustive()
    }
}

#[derive(Deserialize)]
#[serde(tag = "backend", rename_all = "lowercase", deny_unknown_fields)]
enum Config {
    Local {},
    Http {
        #[serde(alias = "vault_url")]
        url: String,
        #[serde(alias = "vault_token_env")]
        token_env: Option<String>,
        #[serde(alias = "vault_token_file")]
        token_file: Option<PathBuf>,
    },
    S3 {
        bucket: String,
        region: String,
        endpoint: Option<String>,
        root: Option<String>,
    },
    WebDav {
        endpoint: String,
        root: Option<String>,
        username: Option<String>,
        password_env: Option<String>,
        token_env: Option<String>,
    },
    GDrive {
        root: String,
        access_token_env: String,
    },
}

impl Config {
    fn load(paths: &VaultPaths) -> CommandResult<Self> {
        let path = paths
            .checked_root()
            .map_err(invalid_argument)?
            .join("config.toml");
        let Some(text) =
            read_regular_text(&path, "config.toml", false).map_err(invalid_argument)?
        else {
            return Ok(Self::Local {});
        };
        toml::from_str(&text)
            .map_err(|error| invalid_argument(toml_diagnostic("config.toml", &text, &error)))
    }

    fn connect(self, paths: &VaultPaths, create: bool) -> CommandResult<Backend> {
        let backend_id = "primary".to_owned();
        let cloud = match self {
            Self::Local {} => {
                use tv_index::directory::{MissingDirectory, checked_directory};
                let root = checked_directory(
                    &paths.vault_dir,
                    if create {
                        MissingDirectory::CreatePrivate
                    } else {
                        MissingDirectory::Reject
                    },
                )
                .map_err(failure)?;
                let vault = if create {
                    LocalFsVault::open_or_create(root)
                } else {
                    LocalFsVault::open_existing(root)
                }
                .map_err(failure)?;
                return Ok(Backend::new(vault.with_backend_id(backend_id)));
            }
            Self::Http {
                url,
                token_env,
                token_file,
            } => {
                let file = token_file.map(|file| paths.root.join(file));
                let token = TokenSource::resolve(token_env.as_deref(), file.as_deref())
                    .map_err(invalid_argument)?;
                return http_backend(&url, &token, &backend_id);
            }
            Self::S3 {
                bucket,
                region,
                endpoint,
                root,
            } => BackendConfig::S3 {
                backend_id,
                bucket,
                region,
                endpoint,
                root,
            },
            Self::WebDav {
                endpoint,
                root,
                username,
                password_env,
                token_env,
            } => BackendConfig::WebDav {
                backend_id,
                endpoint,
                root,
                username,
                password_env,
                token_env,
            },
            Self::GDrive {
                root,
                access_token_env,
            } => BackendConfig::GDrive {
                backend_id,
                root,
                access_token_env,
            },
        };
        OpenDalVault::from_config(&cloud)
            .map(Backend::new)
            .map_err(invalid_argument)
    }
}

impl VaultOptions {
    fn resolve(&self, paths: &VaultPaths) -> CommandResult<Config> {
        let mut config = if let Some(url) = &self.url {
            // Credentials for a configured origin must never follow a URL override.
            Config::Http {
                url: url.clone(),
                token_env: None,
                token_file: None,
            }
        } else if paths.explicit_vault_dir {
            Config::Local {}
        } else {
            Config::load(paths)?
        };
        if self.vault_token_env.is_some() || self.vault_token_file.is_some() {
            let Config::Http {
                token_env,
                token_file,
                ..
            } = &mut config
            else {
                return Err(invalid_argument(
                    "primary token requires --vault-url or an HTTP backend",
                ));
            };
            token_env.clone_from(&self.vault_token_env);
            *token_file = self
                .vault_token_file
                .as_deref()
                .map(std::path::absolute)
                .transpose()
                .map_err(failure)?;
        }
        Ok(config)
    }

    pub(crate) fn is_local(&self, paths: &VaultPaths) -> CommandResult<bool> {
        Ok(matches!(self.resolve(paths)?, Config::Local {}))
    }

    pub(super) fn connect(&self, paths: &VaultPaths, create: bool) -> CommandResult<Backend> {
        self.resolve(paths)?.connect(paths, create)
    }
}

/// Secret bearer token source for an HTTP(S) vault endpoint.
pub(crate) enum TokenSource {
    Env(String),
    File(PathBuf),
}

impl TokenSource {
    pub(crate) fn resolve(variable: Option<&str>, file: Option<&Path>) -> Result<Self, String> {
        match (variable, file) {
            (Some(name), None) if !name.is_empty() && !name.contains(['=', '\0']) => {
                Ok(Self::Env(name.to_owned()))
            }
            (None, Some(path)) => Ok(Self::File(path.to_path_buf())),
            _ => Err(
                "specify exactly one bearer token source (environment variable or file)".to_owned(),
            ),
        }
    }

    fn load(&self) -> Result<String, String> {
        let mut token = match self {
            Self::Env(name) => env::var(name)
                .map_err(|_| "vault token environment variable is unavailable".to_owned())?,
            Self::File(path) => read_regular_text(path, "vault token file", true)?
                .ok_or_else(|| "vault token file is missing".to_owned())?,
        };
        token.truncate(token.trim_end_matches(['\r', '\n']).len());
        Ok(token)
    }
}

pub(crate) fn http_backend(url: &str, token: &TokenSource, id: &str) -> CommandResult<Backend> {
    let base = url
        .parse()
        .map_err(|_| invalid_argument("invalid vault URL, expected an HTTP(S) base URL"))?;
    let token = token.load().map_err(invalid_argument)?;
    let backend = HttpVaultBackend::new(base, token.into()).map_err(invalid_argument)?;
    Ok(Backend::new(backend.with_backend_id(id)))
}

#[cfg(test)]
mod tests {
    use super::Config;

    #[test]
    fn cloud_configuration_accepts_references_but_rejects_inline_credentials() {
        let s3 = "backend='s3'\nbucket='synthetic'\nregion='example'\nroot='cases'";
        let webdav = "backend='webdav'\nendpoint='https://invalid.test/dav'\nusername='tester'\npassword_env='DAV_CREDENTIAL'";
        let drive = "backend='gdrive'\nroot='cases'\naccess_token_env='DRIVE_CREDENTIAL'";
        assert!(matches!(toml::from_str(s3), Ok(Config::S3 { .. })));
        assert!(matches!(toml::from_str(webdav), Ok(Config::WebDav { .. })));
        assert!(matches!(toml::from_str(drive), Ok(Config::GDrive { .. })));
        for raw in [s3, webdav, drive] {
            assert!(toml::from_str::<Config>(&format!("{raw}\npassword='inline'")).is_err());
        }
    }
}
