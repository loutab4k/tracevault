use serde::{Deserialize, Serialize};
use thiserror::Error;
use tv_spec::CaseId;

#[derive(Debug, Error)]
pub enum ImproveError {
    #[error("insufficient evidence: {0}")]
    InsufficientEvidence(String),

    #[error("evaluation failed: {0}")]
    EvalFailed(String),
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
