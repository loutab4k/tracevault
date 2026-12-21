pub mod classification;
pub mod error;
pub mod ids;
#[cfg(kani)]
mod kani_proofs;
pub mod policy;
pub mod schema;
pub mod state;
pub mod trajectory;

pub use classification::{Classification, DataRights, LinkConfidence, Sensitivity};
pub use error::SpecError;
pub use ids::{
    Blake3Digest, CaseId, ContentDigest, HexDigest64, RevisionNumber, SafeFilename, SafeRelPath,
    SnapshotId,
};
pub use policy::{ArchivePolicy, POLICY_SCHEMA_VERSION, PolicyRule};
pub use state::{
    ArtifactLifecycle, ArtifactState, Cleaned, CleanupEligible, Collected, Discovered, Distilled,
    ExactLinkProof, NativeDeleteProof, Quarantined, ReplicatedSecondary, RestoreProof,
    RestoredVerified, Sanitized, SecondaryReplicationProof, TransitionGuards, UploadedPrimary,
    check_state_transition,
};
pub use trajectory::{
    Actor, BLOB_THRESHOLD_BYTES, CaseCard, CaseManifest, CaseManifestInit, CaseMetrics,
    CaseSignals, EventSpan, EventType, KeyDomain, ManifestArtifactEntry, OTF_SCHEMA_VERSION,
    ProjectMetadata, ProvenanceMetadata, ReadView, UntrustedFramePage,
    neutralize_untrusted_closing_tags, neutralize_untrusted_tags, wrap_untrusted_case_data,
    wrap_untrusted_case_data_paged, wrap_untrusted_data, wrap_untrusted_search_results,
};
