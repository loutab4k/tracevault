pub mod gateway;
pub mod mcp;

use thiserror::Error;
use tv_index::{IndexError, IndexReader, SearchHit, SearchQuery};
use tv_spec::{CaseId, HexDigest64, ReadView, RevisionNumber, SpecError};
use tv_vault::{BoxFuture, SanitizedKeyRing, SanitizedVaultReader, VaultError};

pub use gateway::AgentReadGateway;
pub use mcp::{TraceVaultMcpServer, serve_mcp_io, serve_mcp_stdio};

#[derive(Debug, Error)]
pub enum GatewayError {
    #[error("access denied: {0}")]
    AccessDenied(&'static str),

    #[error("not found: {0}")]
    NotFound(String),

    #[error("invalid request: {0}")]
    InvalidRequest(String),

    #[error(transparent)]
    Index(#[from] IndexError),

    #[error(transparent)]
    Vault(#[from] VaultError),

    #[error(transparent)]
    Spec(#[from] SpecError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FetchSource {
    CacheHit,
    VaultObject,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadCaseRequest {
    pub case_id: CaseId,
    pub revision: Option<RevisionNumber>,
    pub view: ReadView,
    pub offset: u32,
    pub limit: u32,
    pub blob_ref: Option<HexDigest64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadCaseResponse {
    pub case_id: CaseId,
    pub revision: RevisionNumber,
    pub view: ReadView,
    pub fetch_source: FetchSource,
    pub redacted: bool,
    pub content: String,
}

pub struct GatewayDeps<I, V, K>
where
    I: IndexReader,
    V: SanitizedVaultReader,
    K: SanitizedKeyRing,
{
    pub index: I,
    pub vault: V,
    pub key_ring: K,
}

impl<I, V, K> std::fmt::Debug for GatewayDeps<I, V, K>
where
    I: IndexReader,
    V: SanitizedVaultReader,
    K: SanitizedKeyRing,
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GatewayDeps")
            .field("vault_backend_id", &self.vault.backend_id())
            .finish_non_exhaustive()
    }
}

pub trait Gateway: Send + Sync {
    fn search_cases(&self, query: &SearchQuery) -> Result<Vec<SearchHit>, GatewayError>;

    fn read_case<'a>(
        &'a self,
        request: &'a ReadCaseRequest,
    ) -> BoxFuture<'a, Result<ReadCaseResponse, GatewayError>>;
}
