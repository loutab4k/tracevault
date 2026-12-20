use std::collections::HashSet;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use bytes::Bytes;
use tempfile::NamedTempFile;
use tv_index::directory::{MissingDirectory, checked_directory};
use tv_index::{IndexReader, IndexedCaseSummary, IndexedRevisionRecord, SqliteIndex};
use tv_spec::{Blake3Digest, CaseCard, CaseId, DataRights, EventSpan, RevisionNumber, SafeRelPath};
use tv_vault::{
    DEFAULT_MAX_DECOMPRESSED_BYTES, SanitizedKeyRing, SanitizedVaultReader, open_sanitized_object,
};

use crate::formats::Writer;
use crate::{
    BoxFuture, ExportError, ExportFilter, ExportReport, ExportRequest, TrajectoryExporter,
};

pub struct VaultTrajectoryExporter<I, V, K> {
    index: I,
    vault: V,
    key_ring: K,
    filter: ExportFilter,
}

impl<I, V, K> fmt::Debug for VaultTrajectoryExporter<I, V, K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultTrajectoryExporter")
            .finish_non_exhaustive()
    }
}

pub(super) struct Trajectory {
    pub card: CaseCard,
    pub revision: RevisionNumber,
    pub rights: DataRights,
    pub events: Vec<EventSpan>,
}

struct Selection {
    id: CaseId,
    revision: RevisionNumber,
    rights: DataRights,
    card: Blake3Digest,
    events: Blake3Digest,
}

fn digest(record: &IndexedRevisionRecord, path: &'static str) -> Result<Blake3Digest, ExportError> {
    let rel = SafeRelPath::parse(path)?;
    if !rel.is_agent_readable_layer() {
        return Err(ExportError::RightsViolation);
    }
    record
        .sanitized_objects
        .get(&rel)
        .cloned()
        .ok_or(ExportError::InvalidTrajectory(path))
}

fn output_parent(path: &Path) -> Result<PathBuf, ExportError> {
    if path.file_name().is_none() {
        return Err(ExportError::Io("expected an output filename".into()));
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let parent = checked_directory(parent, MissingDirectory::Reject)?;
    match fs::symlink_metadata(path) {
        Ok(meta) if !meta.is_file() => {
            Err(ExportError::Io("expected a regular output file".into()))
        }
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
        _ => Ok(parent),
    }
}

fn validate(request: &ExportRequest, filter: &ExportFilter) -> Result<(), ExportError> {
    request.validate()?;
    if !filter.policy_allow_export {
        return Err(ExportError::RightsViolation);
    }
    Ok(())
}

impl<I: IndexReader, V: SanitizedVaultReader, K: SanitizedKeyRing>
    VaultTrajectoryExporter<I, V, K>
{
    #[must_use]
    pub fn new(index: I, vault: V, key_ring: K) -> Self {
        Self {
            index,
            vault,
            key_ring,
            filter: ExportFilter::default(),
        }
    }

    #[must_use]
    pub fn with_filter(mut self, filter: ExportFilter) -> Self {
        self.filter = filter;
        self
    }

    pub async fn export_filtered(
        &self,
        request: &ExportRequest,
        candidates: &[IndexedCaseSummary],
        filter: &ExportFilter,
    ) -> Result<ExportReport, ExportError> {
        validate(request, filter)?;
        let ids = candidates.iter().map(|case| case.case_id.clone()).collect();
        self.write_cases(request, filter, ids).await
    }

    fn current(
        &self,
        id: &CaseId,
    ) -> Result<(IndexedCaseSummary, IndexedRevisionRecord), ExportError> {
        let case = self
            .index
            .get_case(id)?
            .ok_or(ExportError::InvalidTrajectory("missing case"))?;
        let mut rev = self
            .index
            .get_revision(id, None)?
            .ok_or(ExportError::InvalidTrajectory("missing revision"))?;
        if &case.case_id != id || &rev.case_id != id || case.latest_revision != rev.revision {
            return Err(ExportError::InvalidTrajectory("index binding"));
        }
        rev.classification = case.classification.ratchet(rev.classification);
        Ok((case, rev))
    }

    fn select(
        &self,
        request: &ExportRequest,
        filter: &ExportFilter,
        ids: Vec<CaseId>,
    ) -> Result<(Vec<Selection>, usize), ExportError> {
        let mut requested: HashSet<_> = filter.case_ids.iter().collect();
        let explicit = !requested.is_empty();
        let mut seen = HashSet::new();
        let mut selected = Vec::new();
        let mut skipped = 0;
        for id in ids {
            if explicit && !requested.remove(&id) || !seen.insert(id.clone()) {
                continue;
            }
            let (case, rev) = self.current(&id)?;
            if let Err(error) = request.allows_case(rev.classification, filter.policy_allow_export)
            {
                if explicit {
                    return Err(error);
                }
                skipped += 1;
                continue;
            }
            if filter.repo_id.is_some() && filter.repo_id != case.repo_id
                || filter.outcome.as_ref().is_some_and(|o| o != &case.outcome)
                || filter
                    .limit
                    .is_some_and(|max| selected.len() >= max as usize)
            {
                continue;
            }
            selected.push(Selection {
                id,
                revision: rev.revision,
                rights: rev.classification.data_rights(),
                card: digest(&rev, "distilled/card.json")?,
                events: digest(&rev, "sanitized/events.jsonl")?,
            });
        }
        if !requested.is_empty() {
            return Err(ExportError::RightsViolation);
        }
        Ok((selected, skipped))
    }

    async fn read(&self, digest: &Blake3Digest) -> Result<Bytes, ExportError> {
        let encrypted = self.vault.get_sanitized_object(digest).await?;
        Ok(open_sanitized_object(
            digest,
            &encrypted,
            &self.key_ring,
            DEFAULT_MAX_DECOMPRESSED_BYTES,
        )?)
    }

    async fn load(&self, selection: &Selection) -> Result<Trajectory, ExportError> {
        let card: CaseCard = serde_json::from_slice(&self.read(&selection.card).await?)
            .map_err(|_| ExportError::InvalidTrajectory("card JSON"))?;
        if card.case_id != selection.id {
            return Err(ExportError::InvalidTrajectory("card case ID"));
        }
        let bytes = self.read(&selection.events).await?;
        let mut events = Vec::new();
        for line in bytes
            .split(|byte| *byte == b'\n')
            .filter(|line| !line.is_empty())
        {
            let event: EventSpan = serde_json::from_slice(line)
                .map_err(|_| ExportError::InvalidTrajectory("event JSON"))?;
            if event.case_id != selection.id {
                return Err(ExportError::InvalidTrajectory("event case ID"));
            }
            events.push(event);
        }
        Ok(Trajectory {
            card,
            events,
            revision: selection.revision,
            rights: selection.rights,
        })
    }

    async fn write_cases(
        &self,
        request: &ExportRequest,
        filter: &ExportFilter,
        ids: Vec<CaseId>,
    ) -> Result<ExportReport, ExportError> {
        let (selected, skipped_cases) = self.select(request, filter, ids)?;
        let parent = output_parent(&request.output_path)?;
        let mut temp = NamedTempFile::new_in(&parent)?;
        let mut writer = Writer::new(request.format, temp.as_file_mut())?;
        let mut exported_events = 0;
        for case in &selected {
            let data = self.load(case).await?;
            exported_events += data.events.len();
            writer.write(&data)?;
        }
        writer.finish()?;
        temp.as_file().sync_all()?;
        for case in &selected {
            let (_, rev) = self.current(&case.id)?;
            request.allows_case(rev.classification, filter.policy_allow_export)?;
            if rev.revision != case.revision || rev.classification.data_rights() != case.rights {
                return Err(ExportError::RightsViolation);
            }
        }
        if output_parent(&request.output_path)? != parent {
            return Err(ExportError::Io("output directory changed".into()));
        }
        temp.persist(&request.output_path).map_err(|e| e.error)?;
        Ok(ExportReport {
            format: request.format,
            output_path: request.output_path.clone(),
            exported_cases: selected.len(),
            exported_events,
            skipped_cases,
        })
    }
}

impl<V: SanitizedVaultReader, K: SanitizedKeyRing> VaultTrajectoryExporter<SqliteIndex, V, K> {
    pub async fn export_report(
        &self,
        request: &ExportRequest,
    ) -> Result<ExportReport, ExportError> {
        validate(request, &self.filter)?;
        let ids = if self.filter.case_ids.is_empty() {
            self.index
                .list_all_revisions()?
                .into_iter()
                .map(|r| r.case_id)
                .collect()
        } else {
            self.filter.case_ids.clone()
        };
        self.write_cases(request, &self.filter, ids).await
    }
}

impl<V: SanitizedVaultReader, K: SanitizedKeyRing> TrajectoryExporter
    for VaultTrajectoryExporter<SqliteIndex, V, K>
{
    fn export<'a>(
        &'a self,
        request: &'a ExportRequest,
    ) -> BoxFuture<'a, Result<usize, ExportError>> {
        Box::pin(async move { Ok(self.export_report(request).await?.exported_cases) })
    }
}
