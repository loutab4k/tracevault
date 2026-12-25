use std::marker::PhantomData;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::classification::LinkConfidence;
use crate::error::SpecError;
use crate::ids::{CaseId, RevisionNumber, SnapshotId};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub enum ArtifactState {
    Discovered,
    Collected,
    Sanitized,
    Distilled,
    UploadedPrimary,
    RestoredVerified,
    ReplicatedSecondary,
    CleanupEligible,
    Quarantined,
    Cleaned,
}

impl ArtifactState {
    pub const ALL: [Self; 10] = [
        Self::Discovered,
        Self::Collected,
        Self::Sanitized,
        Self::Distilled,
        Self::UploadedPrimary,
        Self::RestoredVerified,
        Self::ReplicatedSecondary,
        Self::CleanupEligible,
        Self::Quarantined,
        Self::Cleaned,
    ];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Discovered => "discovered",
            Self::Collected => "collected",
            Self::Sanitized => "sanitized",
            Self::Distilled => "distilled",
            Self::UploadedPrimary => "uploaded_primary",
            Self::RestoredVerified => "restored_verified",
            Self::ReplicatedSecondary => "replicated_secondary",
            Self::CleanupEligible => "cleanup_eligible",
            Self::Quarantined => "quarantined",
            Self::Cleaned => "cleaned",
        }
    }

    #[must_use]
    pub const fn is_verified(self) -> bool {
        matches!(
            self,
            Self::RestoredVerified
                | Self::ReplicatedSecondary
                | Self::CleanupEligible
                | Self::Quarantined
                | Self::Cleaned
        )
    }

    #[must_use]
    pub const fn is_replicated(self) -> bool {
        matches!(
            self,
            Self::ReplicatedSecondary | Self::CleanupEligible | Self::Quarantined | Self::Cleaned
        )
    }

    #[must_use]
    pub const fn is_uploadable(self) -> bool {
        matches!(
            self,
            Self::Distilled
                | Self::UploadedPrimary
                | Self::RestoredVerified
                | Self::ReplicatedSecondary
        )
    }

    #[must_use]
    pub const fn is_replicable(self) -> bool {
        matches!(self, Self::RestoredVerified | Self::ReplicatedSecondary)
    }

    #[must_use]
    pub const fn is_next_allowed(self, target: Self) -> bool {
        matches!(
            (self, target),
            (Self::Discovered, Self::Collected)
                | (Self::Collected, Self::Sanitized)
                | (Self::Sanitized, Self::Distilled)
                | (Self::Distilled, Self::UploadedPrimary)
                | (Self::UploadedPrimary, Self::RestoredVerified)
                | (Self::RestoredVerified, Self::ReplicatedSecondary)
                | (Self::ReplicatedSecondary, Self::CleanupEligible)
                | (Self::CleanupEligible, Self::Quarantined)
                | (Self::Quarantined, Self::Cleaned)
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransitionGuards {
    pub link_confidence: LinkConfidence,
    pub restore_verified: bool,
    pub replicated_secondary: bool,
    pub native_delete_supported: bool,
}

pub fn check_state_transition(
    from: ArtifactState,
    to: ArtifactState,
    guards: TransitionGuards,
) -> Result<(), SpecError> {
    if !from.is_next_allowed(to) {
        return Err(SpecError::ForbiddenTransition { from, to });
    }
    if matches!(to, ArtifactState::RestoredVerified) && !guards.restore_verified {
        return Err(SpecError::MissingProof {
            target: to,
            requirement: "100% hash-verified round-trip restore proof",
        });
    }
    if matches!(to, ArtifactState::ReplicatedSecondary) && !guards.replicated_secondary {
        return Err(SpecError::MissingProof {
            target: to,
            requirement: "secondary backend replication proof",
        });
    }
    if matches!(
        to,
        ArtifactState::CleanupEligible | ArtifactState::Quarantined | ArtifactState::Cleaned
    ) {
        if !matches!(guards.link_confidence, LinkConfidence::Exact) {
            return Err(SpecError::CleanupBlocked("link_confidence is not exact"));
        }
        if !guards.restore_verified {
            return Err(SpecError::CleanupBlocked(
                "artifact has not reached restored_verified",
            ));
        }
        if !guards.replicated_secondary {
            return Err(SpecError::CleanupBlocked(
                "artifact has not reached replicated_secondary",
            ));
        }
        if !guards.native_delete_supported {
            return Err(SpecError::CleanupBlocked(
                "client lacks verified native deletion method",
            ));
        }
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreProof {
    case_id: CaseId,
    revision: RevisionNumber,
    snapshot_id: SnapshotId,
    verified_files: usize,
}

impl RestoreProof {
    pub fn new(
        case_id: CaseId,
        revision: RevisionNumber,
        snapshot_id: SnapshotId,
        verified_files: usize,
    ) -> Result<Self, SpecError> {
        if verified_files == 0 {
            return Err(SpecError::MissingProof {
                target: ArtifactState::RestoredVerified,
                requirement: "verified_files must be >= 1",
            });
        }
        Ok(Self {
            case_id,
            revision,
            snapshot_id,
            verified_files,
        })
    }

    #[must_use]
    pub const fn case_id(&self) -> &CaseId {
        &self.case_id
    }

    #[must_use]
    pub const fn revision(&self) -> RevisionNumber {
        self.revision
    }

    #[must_use]
    pub const fn snapshot_id(&self) -> &SnapshotId {
        &self.snapshot_id
    }

    #[must_use]
    pub const fn verified_files(&self) -> usize {
        self.verified_files
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecondaryReplicationProof {
    case_id: CaseId,
    revision: RevisionNumber,
    primary_backend_id: String,
    secondary_backend_id: String,
    verified_objects: usize,
}

impl SecondaryReplicationProof {
    pub fn new(
        case_id: CaseId,
        revision: RevisionNumber,
        primary_backend_id: impl Into<String>,
        secondary_backend_id: impl Into<String>,
        verified_objects: usize,
    ) -> Result<Self, SpecError> {
        let primary = primary_backend_id.into();
        let secondary = secondary_backend_id.into();
        if primary.trim().is_empty()
            || secondary.trim().is_empty()
            || primary == secondary
            || verified_objects == 0
        {
            return Err(SpecError::MissingProof {
                target: ArtifactState::ReplicatedSecondary,
                requirement: "distinct non-empty secondary backend and verified_objects >= 1",
            });
        }
        Ok(Self {
            case_id,
            revision,
            primary_backend_id: primary,
            secondary_backend_id: secondary,
            verified_objects,
        })
    }

    #[must_use]
    pub const fn case_id(&self) -> &CaseId {
        &self.case_id
    }

    #[must_use]
    pub const fn revision(&self) -> RevisionNumber {
        self.revision
    }

    #[must_use]
    pub fn primary_backend_id(&self) -> &str {
        &self.primary_backend_id
    }

    #[must_use]
    pub fn secondary_backend_id(&self) -> &str {
        &self.secondary_backend_id
    }

    #[must_use]
    pub const fn verified_objects(&self) -> usize {
        self.verified_objects
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExactLinkProof {
    case_id: CaseId,
    revision: RevisionNumber,
}

impl ExactLinkProof {
    pub fn verify(
        case_id: CaseId,
        revision: RevisionNumber,
        confidence: LinkConfidence,
    ) -> Result<Self, SpecError> {
        match confidence {
            LinkConfidence::Exact => Ok(Self { case_id, revision }),
            LinkConfidence::Heuristic => Err(SpecError::CleanupBlocked(
                "heuristic links cannot obtain ExactLinkProof",
            )),
        }
    }

    #[must_use]
    pub const fn case_id(&self) -> &CaseId {
        &self.case_id
    }

    #[must_use]
    pub const fn revision(&self) -> RevisionNumber {
        self.revision
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeDeleteProof {
    artifact_id: String,
    storage_kind: String,
    command_hint: String,
}

impl NativeDeleteProof {
    pub fn new(
        artifact_id: impl Into<String>,
        storage_kind: impl Into<String>,
        command_hint: impl Into<String>,
    ) -> Result<Self, SpecError> {
        let art = artifact_id.into();
        let kind = storage_kind.into();
        let cmd = command_hint.into();
        if art.trim().is_empty() || cmd.trim().is_empty() {
            return Err(SpecError::CleanupBlocked(
                "native delete proof requires non-empty artifact_id and command_hint",
            ));
        }
        if kind == "sqlite_export" {
            return Err(SpecError::CleanupBlocked(
                "live client sqlite_export cannot be deleted directly",
            ));
        }
        Ok(Self {
            artifact_id: art,
            storage_kind: kind,
            command_hint: cmd,
        })
    }

    #[must_use]
    pub fn artifact_id(&self) -> &str {
        &self.artifact_id
    }

    #[must_use]
    pub fn storage_kind(&self) -> &str {
        &self.storage_kind
    }

    #[must_use]
    pub fn command_hint(&self) -> &str {
        &self.command_hint
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Discovered;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Collected;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sanitized;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Distilled;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UploadedPrimary;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RestoredVerified;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplicatedSecondary;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CleanupEligible;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Quarantined;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cleaned;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactLifecycle<S> {
    artifact_id: String,
    case_id: CaseId,
    revision: RevisionNumber,
    _state: PhantomData<S>,
}

impl<S> ArtifactLifecycle<S> {
    #[must_use]
    pub fn artifact_id(&self) -> &str {
        &self.artifact_id
    }

    #[must_use]
    pub const fn case_id(&self) -> &CaseId {
        &self.case_id
    }

    #[must_use]
    pub const fn revision(&self) -> RevisionNumber {
        self.revision
    }

    fn check_case_rev(&self, case_id: &CaseId, revision: RevisionNumber) -> Result<(), SpecError> {
        if &self.case_id != case_id || self.revision != revision {
            return Err(SpecError::ProofMismatch(
                "proof (case_id, revision) does not match artifact lifecycle",
            ));
        }
        Ok(())
    }

    fn advance<Next>(self) -> ArtifactLifecycle<Next> {
        ArtifactLifecycle {
            artifact_id: self.artifact_id,
            case_id: self.case_id,
            revision: self.revision,
            _state: PhantomData,
        }
    }
}

impl ArtifactLifecycle<Discovered> {
    #[must_use]
    pub fn discover(
        artifact_id: impl Into<String>,
        case_id: CaseId,
        revision: RevisionNumber,
    ) -> Self {
        Self {
            artifact_id: artifact_id.into(),
            case_id,
            revision,
            _state: PhantomData,
        }
    }

    #[must_use]
    pub fn collect(self) -> ArtifactLifecycle<Collected> {
        self.advance()
    }
}

impl ArtifactLifecycle<Collected> {
    #[must_use]
    pub fn sanitize(self) -> ArtifactLifecycle<Sanitized> {
        self.advance()
    }
}

impl ArtifactLifecycle<Sanitized> {
    #[must_use]
    pub fn distill(self) -> ArtifactLifecycle<Distilled> {
        self.advance()
    }
}

impl ArtifactLifecycle<Distilled> {
    pub fn resume(
        state: ArtifactState,
        artifact_id: impl Into<String>,
        case_id: CaseId,
        revision: RevisionNumber,
    ) -> Result<Self, SpecError> {
        if state != ArtifactState::Distilled {
            return Err(SpecError::ForbiddenTransition {
                from: state,
                to: ArtifactState::UploadedPrimary,
            });
        }
        Ok(Self {
            artifact_id: artifact_id.into(),
            case_id,
            revision,
            _state: PhantomData,
        })
    }

    #[must_use]
    pub fn upload_primary(self, _snapshot_id: &SnapshotId) -> ArtifactLifecycle<UploadedPrimary> {
        self.advance()
    }
}

impl ArtifactLifecycle<UploadedPrimary> {
    pub fn resume(
        state: ArtifactState,
        artifact_id: impl Into<String>,
        case_id: CaseId,
        revision: RevisionNumber,
    ) -> Result<Self, SpecError> {
        if state != ArtifactState::UploadedPrimary {
            return Err(SpecError::ForbiddenTransition {
                from: state,
                to: ArtifactState::RestoredVerified,
            });
        }
        Ok(Self {
            artifact_id: artifact_id.into(),
            case_id,
            revision,
            _state: PhantomData,
        })
    }

    pub fn verify_restore(
        self,
        proof: &RestoreProof,
    ) -> Result<ArtifactLifecycle<RestoredVerified>, SpecError> {
        self.check_case_rev(proof.case_id(), proof.revision())?;
        Ok(self.advance())
    }
}

impl ArtifactLifecycle<RestoredVerified> {
    pub fn resume(
        state: ArtifactState,
        artifact_id: impl Into<String>,
        case_id: CaseId,
        revision: RevisionNumber,
    ) -> Result<Self, SpecError> {
        if state != ArtifactState::RestoredVerified {
            return Err(SpecError::ForbiddenTransition {
                from: state,
                to: ArtifactState::ReplicatedSecondary,
            });
        }
        Ok(Self {
            artifact_id: artifact_id.into(),
            case_id,
            revision,
            _state: PhantomData,
        })
    }

    #[must_use]
    pub const fn state(&self) -> ArtifactState {
        ArtifactState::RestoredVerified
    }

    pub fn replicate_secondary(
        self,
        proof: &SecondaryReplicationProof,
    ) -> Result<ArtifactLifecycle<ReplicatedSecondary>, SpecError> {
        self.check_case_rev(proof.case_id(), proof.revision())?;
        Ok(self.advance())
    }
}

impl ArtifactLifecycle<ReplicatedSecondary> {
    #[must_use]
    pub const fn state(&self) -> ArtifactState {
        ArtifactState::ReplicatedSecondary
    }

    pub fn mark_cleanup_eligible(
        self,
        exact: &ExactLinkProof,
        native_delete: &NativeDeleteProof,
    ) -> Result<ArtifactLifecycle<CleanupEligible>, SpecError> {
        self.check_case_rev(exact.case_id(), exact.revision())?;
        if native_delete.artifact_id() != self.artifact_id {
            return Err(SpecError::ProofMismatch(
                "native delete proof artifact_id does not match",
            ));
        }
        Ok(self.advance())
    }
}

impl ArtifactLifecycle<CleanupEligible> {
    #[must_use]
    pub fn quarantine(self) -> ArtifactLifecycle<Quarantined> {
        self.advance()
    }
}

impl ArtifactLifecycle<Quarantined> {
    pub fn clean(
        self,
        native_delete: &NativeDeleteProof,
    ) -> Result<ArtifactLifecycle<Cleaned>, SpecError> {
        if native_delete.artifact_id() != self.artifact_id {
            return Err(SpecError::ProofMismatch(
                "native delete proof artifact_id does not match",
            ));
        }
        Ok(self.advance())
    }
}
