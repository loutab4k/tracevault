use std::fs;
use std::path::Path;

use serde::Serialize;
use tv_index::{IndexReader, SqliteIndex};
use tv_spec::{ArtifactState, LinkConfidence};

/// Eligibility and blockers for a single source artifact.
#[derive(Debug, Clone, Serialize)]
pub struct GcCandidate {
    pub case_id: String,
    pub revision: u32,
    pub artifact_id: String,
    pub source: String,
    pub storage_kind: String,
    pub source_path: String,
    pub size_bytes: u64,
    pub state: String,
    pub link_confidence: String,
    pub eligible: bool,
    pub block_reasons: Vec<&'static str>,
}

/// Read-only cleanup assessment. Deletion remains disabled.
#[derive(Debug, Clone, Serialize)]
pub struct GcDryRunReport {
    pub dry_run: bool,
    pub delete_locked: bool,
    pub candidate_count: usize,
    pub eligible_count: usize,
    pub total_bytes_inspected: u64,
    pub reclaimable_bytes: u64,
    pub candidates: Vec<GcCandidate>,
}

fn is_replicated_or_beyond(state: ArtifactState) -> bool {
    matches!(
        state,
        ArtifactState::ReplicatedSecondary
            | ArtifactState::CleanupEligible
            | ArtifactState::Quarantined
            | ArtifactState::Cleaned
    )
}

/// Inspect all indexed artifacts for the owner-facing dry run.
pub fn evaluate_gc_dry_run(index: &SqliteIndex) -> Result<GcDryRunReport, String> {
    evaluate(index, false)
}

pub(crate) fn visible_gc(index: &SqliteIndex) -> Result<GcDryRunReport, String> {
    evaluate(index, true)
}

fn evaluate(index: &SqliteIndex, searchable_only: bool) -> Result<GcDryRunReport, String> {
    let revisions = index.list_all_revisions().map_err(|e| e.to_string())?;
    let mut candidates = Vec::new();
    let mut total_bytes_inspected = 0u64;

    for summary in revisions {
        if searchable_only
            && index
                .get_case(&summary.case_id)
                .map_err(|e| e.to_string())?
                .is_none_or(|case| case.classification.is_vault_only())
        {
            continue;
        }
        let artifacts = index
            .list_artifacts(&summary.case_id, summary.revision)
            .map_err(|e| e.to_string())?;
        for art in artifacts {
            let mut reasons = vec!["dry_run_mode_v0.2"];
            if summary.link_confidence != LinkConfidence::Exact {
                reasons.push("link_confidence_not_exact");
            }
            if !is_replicated_or_beyond(art.state) {
                reasons.push("missing_replicated_secondary");
            }
            if art.storage_kind == "sqlite_export" || art.storage_kind == "plugin_export" {
                reasons.push("no_native_delete_for_export");
            }
            let disk_bytes =
                fs::metadata(Path::new(&art.source_path)).map_or(art.size_bytes, |m| m.len());
            total_bytes_inspected = total_bytes_inspected.saturating_add(disk_bytes);

            candidates.push(GcCandidate {
                case_id: summary.case_id.as_str().to_owned(),
                revision: summary.revision.get(),
                artifact_id: art.artifact_id,
                source: art.source,
                storage_kind: art.storage_kind,
                source_path: art.source_path,
                size_bytes: disk_bytes,
                state: art.state.as_str().to_owned(),
                link_confidence: match summary.link_confidence {
                    LinkConfidence::Exact => "exact".to_owned(),
                    LinkConfidence::Heuristic => "heuristic".to_owned(),
                },
                eligible: false,
                block_reasons: reasons,
            });
        }
    }

    Ok(GcDryRunReport {
        dry_run: true,
        delete_locked: true,
        candidate_count: candidates.len(),
        eligible_count: 0,
        total_bytes_inspected,
        reclaimable_bytes: 0,
        candidates,
    })
}
