pub mod classification;
pub mod error;
pub mod ids;
#[cfg(kani)]
mod kani_proofs;
pub mod local_path;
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
pub use local_path::{
    has_glob_meta, has_ntfs_ads, has_parent_dir_segment, has_relative_prefix_or_root,
    is_allowed_local_disk_path, is_windows_drive_abs, is_windows_drive_root, join_rel_components,
    looks_like_short_8_3_name, strip_verbatim_disk, strip_win32_trailing_dots_spaces,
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
