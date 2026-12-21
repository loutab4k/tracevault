mod cards;
mod cluster;
mod eval;
mod output;
mod proposal;

use std::fmt;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use tv_index::SearchableCardSource;
use tv_spec::{CaseId, DataRights};

pub use cluster::cluster_failures;
pub use eval::{HoldoutConfig, HoldoutReport, evaluate_holdout, evaluate_holdout_filtered};
pub use output::write_proposal_atomic;
pub use proposal::draft_proposal;

#[derive(Debug, Error)]
pub enum ImproveError {
    #[error("client_nda is vault-only and cannot be included in allowed_rights")]
    ClientNdaNotAllowed,

    #[error("insufficient evidence: {0}")]
    InsufficientEvidence(String),

    #[error("evaluation failed: {0}")]
    EvalFailed(String),

    #[error("proposal output failed: {0}")]
    Output(#[from] std::io::Error),
}

/// Restricts every improvement step to the intersection of rights and repository.
/// The [`SearchableCardSource`] enforces effective rights and excludes vault-only cases.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ImproveFilter {
    /// `None` includes both open and private searchable cases. An empty list selects none.
    pub allowed_rights: Option<Vec<DataRights>>,
    /// Exact repository ID, or `None` for all repositories.
    pub repo_id: Option<String>,
    /// When `false` (default), subagent cases with a `parent_session_id` are excluded from top-level clusters and evals.
    pub include_subagents: bool,
}

impl ImproveFilter {
    pub fn validate(&self) -> Result<(), ImproveError> {
        if self
            .allowed_rights
            .iter()
            .flatten()
            .any(|rights| !rights.allows_agent_read())
        {
            return Err(ImproveError::ClientNdaNotAllowed);
        }
        Ok(())
    }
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

/// Applies the same scope to clustering, fresh proposal evidence, and holdout evaluation.
pub struct CardProposalEngine<'a> {
    source: &'a (dyn SearchableCardSource + Sync),
    filter: ImproveFilter,
}

pub use CardProposalEngine as SqliteProposalEngine;

impl fmt::Debug for CardProposalEngine<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CardProposalEngine").finish_non_exhaustive()
    }
}

impl<'a> CardProposalEngine<'a> {
    #[must_use]
    pub const fn new(source: &'a (dyn SearchableCardSource + Sync)) -> Self {
        Self {
            source,
            filter: ImproveFilter {
                allowed_rights: None,
                repo_id: None,
                include_subagents: false,
            },
        }
    }

    /// Replaces the scope. Each operation validates it before reading any cards.
    #[must_use]
    pub fn with_filter(mut self, filter: ImproveFilter) -> Self {
        self.filter = filter;
        self
    }

    pub fn evaluate_holdout(&self, config: &HoldoutConfig) -> Result<HoldoutReport, ImproveError> {
        evaluate_holdout_filtered(self.source, config, &self.filter)
    }
}

impl ProposalEngine for CardProposalEngine<'_> {
    fn cluster_failures(&self, min_cases: usize) -> Result<Vec<FailureCluster>, ImproveError> {
        cluster_failures(self.source, min_cases, &self.filter)
    }

    fn draft_proposal(&self, cluster: &FailureCluster) -> Result<ProposalDraft, ImproveError> {
        draft_proposal(self.source, cluster, &self.filter)
    }
}
