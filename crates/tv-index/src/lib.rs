pub mod cache;
pub mod directory;
pub mod schema;
pub mod sqlite;

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use tv_spec::{
    ArtifactState, Blake3Digest, CaseCard, CaseId, CaseManifest, Classification, DataRights,
    HexDigest64, LinkConfidence, RevisionNumber, SafeRelPath, SnapshotId, SpecError,
    TransitionGuards,
};

pub use cache::{DEFAULT_CACHE_MAX_BYTES, SecureCache};
pub use sqlite::{
    IndexStats, IndexedArtifactRecord, IndexedRevisionSummary, MigrationState, ReadOnlySqliteIndex,
    SqliteIndex,
};

#[derive(Debug, Error)]
pub enum IndexError {
    #[error("index opened in read-only mode")]
    ReadOnly,

    #[error("case or revision not found: {0}")]
    NotFound(String),

    #[error("immutable revision violation: {0}")]
    ImmutableRevision(String),

    #[error("storage error: {0}")]
    Storage(String),

    #[error(transparent)]
    Spec(#[from] SpecError),
}

impl From<std::io::Error> for IndexError {
    fn from(error: std::io::Error) -> Self {
        Self::Storage(error.to_string())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default)]
pub struct SearchQuery {
    pub query: String,
    pub repo_id: Option<String>,
    pub outcome: Option<String>,
    pub error_tag: Option<String>,
    pub date_from: Option<String>,
    pub date_to: Option<String>,
    pub limit: u32,
    #[serde(default)]
    pub offset: u32,
}

impl Default for SearchQuery {
    fn default() -> Self {
        Self {
            query: String::new(),
            repo_id: None,
            outcome: None,
            error_tag: None,
            date_from: None,
            date_to: None,
            limit: 20,
            offset: 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchHit {
    pub case_id: CaseId,
    pub revision: RevisionNumber,
    pub title: String,
    pub repo_id: Option<String>,
    pub outcome: String,
    pub link_confidence: LinkConfidence,
    pub error_tags: Vec<String>,
    pub snippet: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexedCaseSummary {
    pub case_id: CaseId,
    pub latest_revision: RevisionNumber,
    pub latest_verified_revision: Option<u32>,
    pub state: ArtifactState,
    pub allow_export: bool,
    pub benchmark_candidate: bool,
    pub parent_session_id: Option<String>,
    pub classification: Classification,
    pub link_confidence: LinkConfidence,
    pub repo_id: Option<String>,
    pub outcome: String,
    pub title: String,
    pub updated_at: String,
}

pub type CaseSummary = IndexedCaseSummary;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexedRevisionRecord {
    pub case_id: CaseId,
    pub revision: RevisionNumber,
    /// Current policy for access to this revision, including later restrictions.
    pub classification: Classification,
    /// Staged manifest policy, or the last recorded classification for a legacy row.
    pub original_classification: Classification,
    pub state: ArtifactState,
    pub allow_export: bool,
    pub link_confidence: LinkConfidence,
    pub snapshot_id: Option<SnapshotId>,
    pub manifest_sha256: HexDigest64,
    pub verified_at: Option<String>,
    pub sanitized_objects: BTreeMap<SafeRelPath, Blake3Digest>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DistilledRevisionWrite {
    pub manifest: CaseManifest,
    pub manifest_sha256: HexDigest64,
    pub card: CaseCard,
    pub sanitized_excerpt: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchableCardRecord {
    pub case_id: CaseId,
    pub card_json: String,
}

/// Each lookup checks the case and all its revisions in the same snapshot as the card.
pub trait SearchableCardSource {
    fn list_searchable_cards(
        &self,
        allowed_rights: Option<&[DataRights]>,
        repo_id: Option<&str>,
    ) -> Result<Vec<SearchableCardRecord>, IndexError>;

    fn get_searchable_card(
        &self,
        case_id: &CaseId,
        allowed_rights: Option<&[DataRights]>,
    ) -> Result<Option<SearchableCardRecord>, IndexError>;
}

pub trait IndexReader: Send + Sync {
    fn search_fts(&self, query: &SearchQuery) -> Result<Vec<SearchHit>, IndexError>;

    fn get_case(&self, case_id: &CaseId) -> Result<Option<IndexedCaseSummary>, IndexError>;

    fn get_revision(
        &self,
        case_id: &CaseId,
        revision: Option<RevisionNumber>,
    ) -> Result<Option<IndexedRevisionRecord>, IndexError>;
}

pub trait IndexWriter: IndexReader {
    fn record_distilled_revision(
        &self,
        write: &DistilledRevisionWrite,
    ) -> Result<Classification, IndexError>;

    fn ratchet_classification(
        &self,
        case_id: &CaseId,
        incoming: Classification,
    ) -> Result<Classification, IndexError>;

    fn transition_revision_state(
        &self,
        case_id: &CaseId,
        revision: RevisionNumber,
        target: ArtifactState,
        guards: TransitionGuards,
    ) -> Result<(), IndexError>;
}
