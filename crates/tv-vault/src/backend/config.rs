use std::path::PathBuf;

use opendal::{Operator, services};
#[cfg(feature = "cloud-backends")]
use secrecy::{ExposeSecret, SecretString};

use super::{DEFAULT_CONCURRENCY, OpenDalVault, Storage, apply_resilience_layers};
use crate::VaultError;

#[derive(Clone, PartialEq, Eq)]
pub enum BackendConfig {
    Memory {
        backend_id: String,
    },
    Fs {
        backend_id: String,
        root: PathBuf,
    },
    #[cfg(feature = "cloud-backends")]
    S3 {
        backend_id: String,
        bucket: String,
        region: String,
        endpoint: Option<String>,
        root: Option<String>,
    },
    #[cfg(feature = "cloud-backends")]
    WebDav {
        backend_id: String,
        endpoint: String,
        root: Option<String>,
        username: Option<String>,
        password_env: Option<String>,
        token_env: Option<String>,
    },
    #[cfg(feature = "cloud-backends")]
    GDrive {
        backend_id: String,
        root: String,
        access_token_env: String,
    },
}

impl std::fmt::Debug for BackendConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BackendConfig")
            .field("scheme", &self.scheme())
            .finish_non_exhaustive()
    }
}

impl BackendConfig {
    #[must_use]
    pub fn backend_id(&self) -> &str {
        match self {
            Self::Memory { backend_id } | Self::Fs { backend_id, .. } => backend_id,
            #[cfg(feature = "cloud-backends")]
            Self::S3 { backend_id, .. }
            | Self::WebDav { backend_id, .. }
            | Self::GDrive { backend_id, .. } => backend_id,
        }
    }

    #[must_use]
    pub const fn scheme(&self) -> &'static str {
        match self {
            Self::Memory { .. } => "memory",
            Self::Fs { .. } => "fs",
            #[cfg(feature = "cloud-backends")]
            Self::S3 { .. } => "s3",
            #[cfg(feature = "cloud-backends")]
            Self::WebDav { .. } => "webdav",
            #[cfg(feature = "cloud-backends")]
            Self::GDrive { .. } => "gdrive",
        }
    }

    pub(super) fn build(&self) -> Result<OpenDalVault, VaultError> {
        let (op, concurrency) = match self {
            Self::Memory { .. } => {
                let op = Operator::new(services::Memory::default()).map_err(|e| {
                    VaultError::Backend(format!("init memory backend: {}", e.kind()))
                })?;
                (op, DEFAULT_CONCURRENCY)
            }
            Self::Fs { root, backend_id } => return OpenDalVault::fs(backend_id, root.clone()),
            #[cfg(feature = "cloud-backends")]
            Self::S3 {
                bucket,
                region,
                endpoint,
                root,
                ..
            } => {
                let mut options = vec![("bucket", bucket.clone()), ("region", region.clone())];
                options.extend(endpoint.clone().map(|value| ("endpoint", value)));
                options.extend(root.clone().map(|value| ("root", value)));
                (cloud_operator(self.scheme(), options)?, DEFAULT_CONCURRENCY)
            }
            #[cfg(feature = "cloud-backends")]
            Self::WebDav {
                endpoint,
                root,
                username,
                password_env,
                token_env,
                ..
            } => {
                let auth = resolve_webdav_auth(
                    username.as_deref(),
                    password_env.as_deref(),
                    token_env.as_deref(),
                )?;
                let mut options = vec![("endpoint", endpoint.clone())];
                options.extend(root.clone().map(|value| ("root", value)));
                match auth {
                    WebDavAuth::Anonymous => {}
                    WebDavAuth::Basic {
                        username,
                        password_env,
                    } => {
                        options.push(("username", username.to_owned()));
                        if let Some(name) = password_env {
                            options.push(("password", credential(name)?));
                        }
                    }
                    WebDavAuth::Bearer { token_env } => {
                        options.push(("token", credential(token_env)?));
                    }
                }
                (cloud_operator(self.scheme(), options)?, 4)
            }
            #[cfg(feature = "cloud-backends")]
            Self::GDrive {
                root,
                access_token_env,
                ..
            } => {
                let options = vec![
                    ("root", root.clone()),
                    ("access_token", credential(access_token_env)?),
                ];
                (cloud_operator(self.scheme(), options)?, 2)
            }
        };
        Ok(OpenDalVault {
            backend_id: self.backend_id().to_owned(),
            scheme: self.scheme(),
            fingerprint: Some(self.fingerprint(&op)),
            storage: Storage::Operator(apply_resilience_layers(op, concurrency)),
        })
    }

    fn fingerprint(&self, op: &Operator) -> [u8; 32] {
        let info = op.info();
        let scope = match self {
            Self::Memory { .. } | Self::Fs { .. } => info.name(),
            #[cfg(feature = "cloud-backends")]
            Self::S3 {
                bucket, endpoint, ..
            } => {
                let host = endpoint
                    .as_deref()
                    .unwrap_or_default()
                    .trim_end_matches('/');
                format!("{host}/{bucket}")
            }
            #[cfg(feature = "cloud-backends")]
            Self::WebDav { endpoint, .. } => endpoint.trim_end_matches('/').to_owned(),
            #[cfg(feature = "cloud-backends")]
            Self::GDrive {
                access_token_env, ..
            } => access_token_env.clone(),
        };
        let location = format!("{}\0{}\0{}", self.scheme(), scope, info.root());
        blake3::hash(location.as_bytes()).into()
    }
}

#[cfg(feature = "cloud-backends")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WebDavAuth<'a> {
    Anonymous,
    Basic {
        username: &'a str,
        password_env: Option<&'a str>,
    },
    Bearer {
        token_env: &'a str,
    },
}

#[cfg(feature = "cloud-backends")]
fn resolve_webdav_auth<'a>(
    username: Option<&'a str>,
    password_env: Option<&'a str>,
    token_env: Option<&'a str>,
) -> Result<WebDavAuth<'a>, VaultError> {
    match (username, password_env, token_env) {
        (None, None, None) => Ok(WebDavAuth::Anonymous),
        (Some(username), password_env, None) if !username.trim().is_empty() => {
            Ok(WebDavAuth::Basic {
                username,
                password_env,
            })
        }
        (None, None, Some(token_env)) => Ok(WebDavAuth::Bearer { token_env }),
        _ => Err(VaultError::Backend(
            "invalid or conflicting WebDAV authentication settings".into(),
        )),
    }
}

#[cfg(feature = "cloud-backends")]
fn credential(name: &str) -> Result<String, VaultError> {
    let value = std::env::var(name)
        .map(SecretString::from)
        .map_err(|_| VaultError::Backend("missing cloud credential environment variable".into()))?;
    if value.expose_secret().trim().is_empty() {
        return Err(VaultError::Backend("empty cloud credential".into()));
    }
    Ok(value.expose_secret().to_owned())
}

#[cfg(feature = "cloud-backends")]
fn cloud_operator(scheme: &str, mut options: Vec<(&str, String)>) -> Result<Operator, VaultError> {
    opendal::install_default();
    options.push(("context.http.timeout", "60s".into()));
    Operator::via_iter(
        scheme,
        options
            .into_iter()
            .map(|(key, value)| (key.to_owned(), value)),
    )
    .map_err(|e| VaultError::Backend(format!("init {scheme} backend: {}", e.kind())))
}
