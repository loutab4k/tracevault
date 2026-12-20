mod cards;
mod cluster;
mod eval;
mod output;
mod proposal;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use tv_index::SqliteIndex;
use tv_spec::CaseId;

pub use eval::{HoldoutConfig, HoldoutReport, evaluate_holdout};
pub use output::write_proposal_atomic;

#[derive(Debug, Error)]
pub enum ImproveError {
    #[error("insufficient evidence: {0}")]
    InsufficientEvidence(String),

    #[error("evaluation failed: {0}")]
    EvalFailed(String),

    #[error("proposal output failed: {0}")]
    Output(#[from] std::io::Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FixLadderLevel {
    TestLinterHook,
    ToolOrCliGuard,
    ProjectRule,
    SharedPolicy,
    PromptHint,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FailureCluster {
    pub error_tag: String,
    pub case_ids: Vec<CaseId>,
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProposalDraft {
    pub proposal_id: String,
    pub error_tag: String,
    pub fix_ladder_level: FixLadderLevel,
    pub target_repo: String,
    pub markdown: String,
}

pub trait ProposalEngine: Send + Sync {
    fn cluster_failures(&self, min_cases: usize) -> Result<Vec<FailureCluster>, ImproveError>;
    fn draft_proposal(&self, cluster: &FailureCluster) -> Result<ProposalDraft, ImproveError>;
}

#[derive(Debug)]
pub struct SqliteProposalEngine<'a> {
    index: &'a SqliteIndex,
}

impl<'a> SqliteProposalEngine<'a> {
    #[must_use]
    pub const fn new(index: &'a SqliteIndex) -> Self {
        Self { index }
    }
}

impl ProposalEngine for SqliteProposalEngine<'_> {
    fn cluster_failures(&self, min_cases: usize) -> Result<Vec<FailureCluster>, ImproveError> {
        cluster::failures(self.index, min_cases)
    }

    fn draft_proposal(&self, cluster: &FailureCluster) -> Result<ProposalDraft, ImproveError> {
        proposal::draft(self.index, cluster)
    }
}
