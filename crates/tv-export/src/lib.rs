mod exporter;
mod formats;
mod parquet_writer;

use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;

pub use exporter::VaultTrajectoryExporter;
use serde::Serialize;
use thiserror::Error;
use tv_spec::{CaseId, Classification, DataRights, SpecError};

/// Schema version of each trajectory in the ATIF-v1.6 JSON array.
pub const ATIF_SCHEMA_VERSION: &str = "ATIF-v1.6";

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Debug, Error)]
pub enum ExportError {
    #[error("export refused: client_nda, secret, or disallowed policy cases cannot be exported")]
    RightsViolation,

    #[error("case {0} has no verified revision (run upload-and-verify first)")]
    UnverifiedRevision(CaseId),

    #[error("case not found: {0}")]
    CaseNotFound(CaseId),

    #[error("export request must specify at least one allowed data_rights tier")]
    EmptyRightsFilter,

    #[error("output error: {0}")]
    Io(String),

    #[error("invalid or inconsistent trajectory: {0}")]
    InvalidTrajectory(&'static str),

    #[error(transparent)]
    Index(#[from] tv_index::IndexError),

    #[error(transparent)]
    Vault(#[from] tv_vault::VaultError),

    #[error(transparent)]
    Parquet(#[from] parquet::errors::ParquetError),

    #[error(transparent)]
    Arrow(#[from] arrow_schema::ArrowError),

    #[error(transparent)]
    Spec(#[from] SpecError),
}

impl From<std::io::Error> for ExportError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error.to_string())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ExportFormat {
    Parquet,
    /// A JSON array of trajectories, each pinned to [`ATIF_SCHEMA_VERSION`].
    AtifJson,
    SftJsonl,
    /// One preference pair per case with nonblank chosen and rejected answers.
    DpoJsonl,
    RlvrJsonl,
    SweBench,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExportFilter {
    pub repo_id: Option<String>,
    pub outcome: Option<String>,
    pub case_ids: Vec<CaseId>,
    pub limit: Option<u32>,
    pub policy_allow_export: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ExportReport {
    pub format: ExportFormat,
    pub output_path: PathBuf,
    pub exported_cases: usize,
    pub exported_events: usize,
    pub skipped_cases: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportRequest {
    pub format: ExportFormat,
    pub output_path: PathBuf,
    pub allowed_rights: Vec<DataRights>,
}

impl ExportRequest {
    pub fn validate(&self) -> Result<(), ExportError> {
        if self.allowed_rights.is_empty() {
            return Err(ExportError::EmptyRightsFilter);
        }
        if self
            .allowed_rights
            .iter()
            .any(|r| matches!(r, DataRights::ClientNda))
        {
            return Err(ExportError::RightsViolation);
        }
        Ok(())
    }

    pub fn allows_case(
        &self,
        classification: Classification,
        policy_allow_export: bool,
    ) -> Result<(), ExportError> {
        self.validate()?;
        if !classification.effective_allow_export(policy_allow_export) {
            return Err(ExportError::RightsViolation);
        }
        if !self.allowed_rights.contains(&classification.data_rights()) {
            return Err(ExportError::RightsViolation);
        }
        Ok(())
    }
}

pub trait TrajectoryExporter: Send + Sync {
    fn export<'a>(
        &'a self,
        request: &'a ExportRequest,
    ) -> BoxFuture<'a, Result<usize, ExportError>>;
}
