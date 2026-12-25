use std::{fmt, io::Read, path::Path};

use axum::http::{HeaderMap, header::AUTHORIZATION};
use secrecy::{ExposeSecret, ExposeSecretMut, SecretBox, SecretString};
use subtle::{Choice, ConstantTimeEq};

use crate::{
    DaemonAuthMode, DaemonConfig, DaemonError,
    paths::{open_checked, resolve_config_path},
};

const MAX_TOKEN_FILE_BYTES: usize = 4096;

pub(crate) fn load_token_file(path: &Path) -> Result<SecretString, DaemonError> {
    let path = resolve_config_path(path).map_err(|_| DaemonError::Token)?;
    let (file, meta) = open_checked(&path).map_err(|_| DaemonError::Token)?;
    #[cfg(unix)]
    if std::os::unix::fs::MetadataExt::mode(&meta) & 0o077 != 0 {
        return Err(DaemonError::Token);
    }
    if meta.len() > MAX_TOKEN_FILE_BYTES as u64 {
        return Err(DaemonError::Token);
    }
    let mut raw = SecretBox::new(Box::new(Vec::with_capacity(MAX_TOKEN_FILE_BYTES + 1)));
    file.take(MAX_TOKEN_FILE_BYTES as u64 + 1)
        .read_to_end(raw.expose_secret_mut())
        .map_err(|_| DaemonError::Token)?;
    let raw = std::str::from_utf8(raw.expose_secret()).map_err(|_| DaemonError::Token)?;
    if raw.len() as u64 != meta.len() {
        return Err(DaemonError::Token);
    }
    let token = SecretString::from(raw.trim_end_matches(['\r', '\n']));
    validate(&token)?;
    Ok(token)
}

fn validate(token: &SecretString) -> Result<(), DaemonError> {
    let value = token.expose_secret();
    if value.len() < 32 || value.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(DaemonError::Token);
    }
    Ok(())
}

/// A length-bound bearer token fingerprint. Debug output omits the fingerprint.
#[derive(Clone)]
pub struct BearerAuth {
    hash: blake3::Hash,
    len: usize,
}

impl fmt::Debug for BearerAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BearerAuth").finish_non_exhaustive()
    }
}

impl BearerAuth {
    /// Rejects credentials shorter than 32 bytes or containing whitespace or controls.
    pub fn new(token: &SecretString) -> Result<Self, DaemonError> {
        validate(token)?;
        Ok(Self::fingerprint(token.expose_secret().as_bytes()))
    }

    fn fingerprint(bytes: &[u8]) -> Self {
        Self {
            hash: blake3::hash(bytes),
            len: bytes.len(),
        }
    }

    fn from_headers(headers: &HeaderMap) -> Option<Self> {
        let mut values = headers.get_all(AUTHORIZATION).iter();
        let token = values.next()?.as_bytes().strip_prefix(b"Bearer ")?;
        values.next().is_none().then(|| Self::fingerprint(token))
    }

    fn matches(&self, candidate: &Self) -> Choice {
        self.hash.as_bytes().ct_eq(candidate.hash.as_bytes()) & self.len.ct_eq(&candidate.len)
    }

    /// Requires exactly one matching Authorization header.
    #[must_use]
    pub fn verify(&self, headers: &HeaderMap) -> bool {
        Self::from_headers(headers).is_some_and(|candidate| bool::from(self.matches(&candidate)))
    }
}

#[derive(Debug)]
pub(crate) struct RouteAuth {
    write: Option<BearerAuth>,
    mcp_read: Option<BearerAuth>,
}

pub(crate) enum Access {
    Granted,
    Unauthorized,
    Forbidden,
}

impl RouteAuth {
    pub(crate) fn new(cfg: &DaemonConfig) -> Result<Self, DaemonError> {
        match &cfg.auth {
            DaemonAuthMode::Legacy(token) => {
                let combined = BearerAuth::new(token)?;
                Ok(Self {
                    write: Some(combined.clone()),
                    mcp_read: Some(combined),
                })
            }
            DaemonAuthMode::Scoped { write, mcp_read } => {
                if write.is_none() && mcp_read.is_none() {
                    return Err(DaemonError::Token);
                }
                let write = write.as_ref().map(BearerAuth::new).transpose()?;
                let mcp_read = mcp_read.as_ref().map(BearerAuth::new).transpose()?;
                if let (Some(a), Some(b)) = (&write, &mcp_read)
                    && bool::from(a.matches(b))
                {
                    return Err(DaemonError::Token);
                }
                Ok(Self { write, mcp_read })
            }
        }
    }

    pub(crate) fn mcp_configured(&self) -> bool {
        self.mcp_read.is_some()
    }

    pub(crate) fn authorize(&self, headers: &HeaderMap, mcp: bool) -> Access {
        let Some(token) = BearerAuth::from_headers(headers) else {
            return Access::Unauthorized;
        };
        let matches = |expected: &BearerAuth| expected.matches(&token);
        let write = self.write.as_ref().map_or(Choice::from(0), matches);
        let read = self.mcp_read.as_ref().map_or(Choice::from(0), matches);
        if !bool::from(write | read) {
            Access::Unauthorized
        } else if bool::from(if mcp { read } else { write }) {
            Access::Granted
        } else {
            Access::Forbidden
        }
    }
}
