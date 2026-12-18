use thiserror::Error;

use crate::state::ArtifactState;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum SpecError {
    #[error("invalid case_id: {0:?}")]
    InvalidCaseId(String),

    #[error("invalid revision number: {0} (must be in 1..=u32::MAX)")]
    InvalidRevision(u32),

    #[error("revision number overflow")]
    RevisionOverflow,

    #[error("invalid {kind} digest: {value:?}")]
    InvalidDigest { kind: &'static str, value: String },

    #[error("invalid snapshot_id: {0:?}")]
    InvalidSnapshotId(String),

    #[error("invalid relative path: {0:?}")]
    InvalidRelativePath(String),

    #[error("invalid single filename component: {0:?}")]
    InvalidFilename(String),

    #[error("invalid classification: client_nda requires sensitivity = secret")]
    InvalidClassification,

    #[error("invalid manifest: {0}")]
    InvalidManifest(String),

    #[error("forbidden state transition: {from:?} -> {to:?}")]
    ForbiddenTransition {
        from: ArtifactState,
        to: ArtifactState,
    },

    #[error("transition to {target:?} requires {requirement}")]
    MissingProof {
        target: ArtifactState,
        requirement: &'static str,
    },

    #[error("proof identity mismatch: {0}")]
    ProofMismatch(&'static str),

    #[error("cleanup blocked: {0}")]
    CleanupBlocked(&'static str),

    #[error("invalid archive policy: {0}")]
    InvalidPolicy(String),

    #[error("failed to parse archive policy TOML: {0}")]
    PolicyParse(String),
}
