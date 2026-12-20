use std::fmt;

use axum::http::{HeaderMap, header::AUTHORIZATION};
use secrecy::{ExposeSecret, SecretString};
use subtle::ConstantTimeEq;

use crate::DaemonError;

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
    pub fn new(token: &SecretString) -> Result<Self, DaemonError> {
        let value = token.expose_secret();
        if value.len() < 32 || value.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(DaemonError::Token);
        }
        Ok(Self {
            hash: blake3::hash(value.as_bytes()),
            len: value.len(),
        })
    }

    #[must_use]
    pub fn verify(&self, headers: &HeaderMap) -> bool {
        let mut values = headers.get_all(AUTHORIZATION).iter();
        let (Some(value), None) = (values.next(), values.next()) else {
            return false;
        };
        let Some(token) = value.as_bytes().strip_prefix(b"Bearer ") else {
            return false;
        };
        let hash = blake3::hash(token);
        bool::from(self.hash.as_bytes().ct_eq(hash.as_bytes()) & self.len.ct_eq(&token.len()))
    }
}
