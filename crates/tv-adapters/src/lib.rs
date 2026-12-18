use std::path::PathBuf;

use bytes::Bytes;
use thiserror::Error;
use tv_spec::{Actor, EventType, HexDigest64, SafeFilename, SpecError};

#[derive(Debug, Error)]
pub enum AdapterError {
    #[error("session not found: {0}")]
    NotFound(String),

    #[error("read-only source failure: {0}")]
    SourceIo(String),

    #[error("malformed source record: {0}")]
    MalformedRecord(String),

    #[error("external adapter protocol error: {0}")]
    PluginProtocol(String),

    #[error(transparent)]
    Spec(#[from] SpecError),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredSession {
    pub source: String,
    pub native_id: String,
    pub title: String,
    pub cwd: Option<PathBuf>,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawArtifactPayload {
    pub artifact_id: String,
    pub source: String,
    pub storage_kind: String,
    pub source_path: PathBuf,
    pub raw_filename: SafeFilename,
    pub raw_bytes: Bytes,
    pub raw_sha256: HexDigest64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawAdapterEvent {
    pub span_id: String,
    pub parent_span_id: Option<String>,
    pub ts: String,
    pub source: String,
    pub actor: Actor,
    pub event_type: EventType,
    pub tool_name: Option<String>,
    pub exit_code: Option<i32>,
    pub tokens: Option<u64>,
    pub duration_ms: Option<u64>,
    pub raw_content: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceSession {
    pub source: String,
    pub native_id: String,
    pub title: String,
    pub cwd: Option<PathBuf>,
    pub repo_id: Option<String>,
    pub branch: Option<String>,
    pub base_commit: Option<String>,
    pub final_commit: Option<String>,
    pub created_at: String,
    pub updated_at: String,
    pub models: Vec<String>,
    pub linked_native_ids: Vec<(String, String)>,
    pub first_user_text: String,
    pub outcome: String,
    pub raw_artifact: RawArtifactPayload,
    pub events: Vec<RawAdapterEvent>,
}

pub trait SourceAdapter: Send + Sync {
    fn source_name(&self) -> &str;

    fn discover(&self) -> Result<Vec<DiscoveredSession>, AdapterError>;

    fn load_session(&self, native_id: &str) -> Result<SourceSession, AdapterError>;

    fn native_delete_command(&self, _native_id: &str) -> Option<String> {
        None
    }
}
