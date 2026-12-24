pub mod blobs;
pub mod claude;
pub mod codex;
pub mod distiller;
pub mod gemini_cli;
pub mod git_origin;
pub mod hash;
pub mod linker;
pub mod opencode;
pub mod packager;
pub mod plugin;
pub mod policy_rules;
pub mod sqlite_snapshot;
pub mod t3;
pub mod zed;

use std::path::PathBuf;

use bytes::Bytes;
use thiserror::Error;
use tv_spec::{Actor, EventType, HexDigest64, SafeFilename, SpecError};

pub use blobs::{BLOB_THRESHOLD_BYTES, OffloadOutcome, PREVIEW_EDGE_CHARS, offload_event_content};
pub use claude::ClaudeAdapter;
pub use codex::{CodexAdapter, CodexThreadSummary, has_unsafe_repo_path, normalize_repo_id};
pub use distiller::{CardDistiller, DeterministicCardDistiller, DistillInput};
pub use gemini_cli::GeminiCliAdapter;
pub use git_origin::{
    CwdOriginScan, canonicalize_deepest_ancestor, collect_repo_ids_for_cwd, infer_repo_id_from_cwd,
    inspect_cwd_origins,
};
pub use linker::{LinkedCase, find_heuristic_codex_match, link_sessions, make_case_id};
pub use opencode::OpenCodeAdapter;
pub use packager::{StageOptions, StagedCase, stage_case, validate_exclude_patterns};
pub use plugin::{PluginAdapter, discover_plugin_adapters};
pub use policy_rules::{CompiledPolicyRules, PolicySessionTarget};
pub use sqlite_snapshot::{DEFAULT_BACKUP_MAX_BYTES, with_readonly_sqlite_snapshot};
pub use t3::T3Adapter;
pub use zed::ZedAdapter;

pub const DEFAULT_MAX_DECOMPRESSED_BYTES: u64 = 128 * 1024 * 1024;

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

    #[error("invalid archive policy: {0}")]
    InvalidPolicy(String),

    #[error("collection refused by exclude_paths: {0}")]
    ExcludedPath(String),

    #[error(transparent)]
    Spec(#[from] SpecError),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredSession {
    pub source: String,
    pub native_id: String,
    pub title: String,
    pub cwd: Option<PathBuf>,
    pub repo_id: Option<String>,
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
    pub reasoning: Option<String>,
}

fn outcome_from_events(events: &[RawAdapterEvent]) -> String {
    for event in events.iter().rev() {
        if event.event_type == EventType::Error || event.exit_code.is_some_and(|code| code != 0) {
            return "failed".to_owned();
        }
        if (event.event_type == EventType::ToolResult && event.exit_code == Some(0))
            || (event.actor == Actor::Assistant
                && event.event_type == EventType::Message
                && !event.raw_content.trim().is_empty())
        {
            break;
        }
    }
    "success".to_owned()
}

fn numeric_exit_code(value: &serde_json::Value) -> Option<i32> {
    value.as_i64().and_then(|code| i32::try_from(code).ok())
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
    pub parent_session_id: Option<String>,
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
