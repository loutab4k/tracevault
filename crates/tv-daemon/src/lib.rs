pub mod auth;
pub mod cas_store;
pub mod config;
pub mod error;
mod paths;
pub mod replicator;
pub mod server;

pub use auth::BearerAuth;
pub use cas_store::OpaqueCasStore;
pub use config::{DaemonAuthMode, DaemonConfig};
pub use error::DaemonError;
pub use replicator::{ReplicationReport, replicate_revision_opaque};
pub use server::{DaemonState, build_router};

pub const DAEMON_SCHEMA_VERSION: &str = tv_spec::OTF_SCHEMA_VERSION;
