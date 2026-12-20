use std::{
    net::{Ipv4Addr, SocketAddr},
    path::PathBuf,
};

use secrecy::SecretString;

pub const DEFAULT_BIND: SocketAddr =
    SocketAddr::V4(std::net::SocketAddrV4::new(Ipv4Addr::LOCALHOST, 8787));
pub const DEFAULT_SECONDARY_ID: &str = "secondary";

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
    pub auth_token: SecretString,
    pub max_object_bytes: usize,
}

impl DaemonConfig {
    #[must_use]
    pub fn new(vault_home: PathBuf, auth_token: SecretString) -> Self {
        Self {
            bind: DEFAULT_BIND,
            vault_dir: vault_home.join("vault"),
            index_db: vault_home.join("index.sqlite"),
            cache_dir: vault_home.join("cache"),
            sanitized_key: vault_home.join("keys/sanitized.agekey"),
            vault_home,
            secondary_dir: None,
            secondary_backend_id: DEFAULT_SECONDARY_ID.to_owned(),
            auth_token,
            max_object_bytes: 256 * 1024 * 1024,
        }
    }
}
