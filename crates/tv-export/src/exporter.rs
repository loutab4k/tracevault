use std::collections::HashSet;
use std::fmt;
use std::fs;
use std::io::BufRead;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use bytes::Bytes;
use tempfile::NamedTempFile;
use tv_index::directory::{MissingDirectory, checked_directory};
use tv_index::{IndexReader, IndexedCaseSummary, IndexedRevisionRecord, ReadOnlySqliteIndex};
use tv_spec::{Blake3Digest, CaseCard, CaseId, DataRights, EventSpan, RevisionNumber, SafeRelPath};
use tv_vault::{
    DEFAULT_MAX_DECOMPRESSED_BYTES, SanitizedKeyRing, SanitizedVaultReader, open_sanitized_object,
};

use crate::formats::Writer;
use crate::{
    BoxFuture, ExportError, ExportFilter, ExportReport, ExportRequest, TrajectoryExporter,
};

type RepoVetoFn = Arc<dyn Fn(Option<&str>) -> bool + Send + Sync>;

pub struct VaultTrajectoryExporter<I, V, K> {
    index: I,
    vault: V,
    key_ring: K,
    filter: ExportFilter,
    repo_veto: Option<RepoVetoFn>,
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
}

impl Trajectory {
    pub fn events(
        &self,
        mut reader: impl BufRead,
        mut emit: impl FnMut(EventSpan) -> Result<(), ExportError>,
    ) -> Result<usize, ExportError> {
        let mut line = Vec::new();
        let mut count = 0;
        loop {
            line.clear();
            if reader.read_until(b'\n', &mut line)? == 0 {
                return Ok(count);
            }
            if matches!(line.as_slice(), b"\n" | b"\r\n") {
                continue;
            }
            let event: EventSpan = serde_json::from_slice(&line)
                .map_err(|_| ExportError::InvalidTrajectory("event JSON"))?;
            if event.case_id != self.card.case_id {
                return Err(ExportError::InvalidTrajectory("event case ID"));
            }
            emit(event)?;
            count += 1;
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SelectionMode {
    Bulk,
    ExplicitIds,
}

impl SelectionMode {
    fn from_filter(filter: &ExportFilter) -> Self {
        if filter.case_ids.is_empty() {
            Self::Bulk
        } else {
            Self::ExplicitIds
        }
    }
}

#[derive(Default)]
struct SelectedCases {
    cases: Vec<Selection>,
    skipped: usize,
}

#[derive(PartialEq, Eq)]
struct Selection {
    id: CaseId,
    revision: RevisionNumber,
    rights: DataRights,
    card: Blake3Digest,
    events: Blake3Digest,
}

impl Selection {
    fn from_revision(rev: &IndexedRevisionRecord) -> Result<Self, ExportError> {
        Ok(Self {
            id: rev.case_id.clone(),
            revision: rev.revision,
            rights: rev.classification.data_rights(),
            card: digest(rev, "distilled/card.json")?,
            events: digest(rev, "sanitized/events.jsonl")?,
        })
    }
}

impl ExportFilter {
    fn matches(&self, repo_id: Option<&str>, outcome: &str) -> bool {
        (self.repo_id.is_none() || self.repo_id.as_deref() == repo_id)
            && self.outcome.as_deref().is_none_or(|value| value == outcome)
    }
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
            repo_veto: None,
        }
    }

    #[must_use]
    pub fn with_filter(mut self, filter: ExportFilter) -> Self {
        self.filter = filter;
        self
    }

    #[must_use]
    pub fn with_repo_export_veto(
        mut self,
        veto: impl Fn(Option<&str>) -> bool + Send + Sync + 'static,
    ) -> Self {
        self.repo_veto = Some(Arc::new(veto));
        self
    }

    fn is_repo_vetoed(&self, repo_id: Option<&str>) -> bool {
        self.repo_veto.as_ref().is_some_and(|check| check(repo_id))
    }

    /// Restricts export to candidate IDs and reloads their permissions from the index.
    pub async fn export_filtered(
        &self,
        request: &ExportRequest,
        candidates: &[IndexedCaseSummary],
        filter: &ExportFilter,
    ) -> Result<ExportReport, ExportError> {
        validate(request, filter)?;
        let selected =
            self.select_ids(request, filter, candidates.iter().map(|case| &case.case_id))?;
        self.write_cases(request, filter, selected).await
    }

    fn current_case(&self, id: &CaseId) -> Result<IndexedCaseSummary, ExportError> {
        let case = self
            .index
            .get_case(id)?
            .ok_or_else(|| ExportError::CaseNotFound(id.clone()))?;
        if &case.case_id != id {
            return Err(ExportError::InvalidTrajectory("index binding"));
        }
        Ok(case)
    }

    fn verified_revision(
        &self,
        request: &ExportRequest,
        filter: &ExportFilter,
        case: &IndexedCaseSummary,
    ) -> Result<IndexedRevisionRecord, ExportError> {
        let allowed = filter.policy_allow_export
            && case.allow_export
            && !self.is_repo_vetoed(case.repo_id.as_deref());
        request.allows_case(case.classification, allowed)?;
        let unverified = || ExportError::UnverifiedRevision(case.case_id.clone());
        let number = RevisionNumber::new(case.latest_verified_revision.ok_or_else(unverified)?)?;
        if number.get() > case.latest_revision.get() {
            return Err(ExportError::InvalidTrajectory("index binding"));
        }
        let mut rev = self
            .index
            .get_revision(&case.case_id, Some(number))?
            .ok_or_else(unverified)?;
        if rev.case_id != case.case_id || rev.revision != number {
            return Err(ExportError::InvalidTrajectory("index binding"));
        }
        rev.classification = case
            .classification
            .ratchet(rev.classification)
            .ratchet(rev.original_classification);
        request.allows_case(rev.classification, allowed && rev.allow_export)?;
        if rev.verified_at.is_none() || !rev.state.is_verified() {
            return Err(unverified());
        }
        Ok(rev)
    }

    fn select(
        &self,
        request: &ExportRequest,
        filter: &ExportFilter,
        mode: SelectionMode,
        case: &IndexedCaseSummary,
        selected: &mut SelectedCases,
    ) -> Result<(), ExportError> {
        let rev = match self.verified_revision(request, filter, case) {
            Err(ExportError::RightsViolation | ExportError::UnverifiedRevision(_))
                if mode == SelectionMode::Bulk =>
            {
                selected.skipped += 1;
                return Ok(());
            }
            result => result?,
        };
        // The summary describes the newest revision, which may still be unverified.
        if filter.limit == Some(0)
            || (case.latest_revision == rev.revision
                && !filter.matches(case.repo_id.as_deref(), &case.outcome))
        {
            return Ok(());
        }
        selected.cases.push(Selection::from_revision(&rev)?);
        Ok(())
    }

    fn select_ids<'a>(
        &self,
        request: &ExportRequest,
        filter: &ExportFilter,
        ids: impl Iterator<Item = &'a CaseId>,
    ) -> Result<SelectedCases, ExportError> {
        let mode = SelectionMode::from_filter(filter);
        let mut requested: HashSet<_> = filter.case_ids.iter().collect();
        let mut seen = HashSet::new();
        let mut selected = SelectedCases::default();
        for id in ids {
            let include = match mode {
                SelectionMode::Bulk => seen.insert(id),
                SelectionMode::ExplicitIds => requested.remove(id),
            };
            if include {
                self.select(
                    request,
                    filter,
                    mode,
                    &self.current_case(id)?,
                    &mut selected,
                )?;
            }
        }
        if let Some(id) = filter.case_ids.iter().find(|id| requested.contains(*id)) {
            return Err(ExportError::CaseNotFound(id.clone()));
        }
        Ok(selected)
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
        Ok(Trajectory {
            card,
            revision: selection.revision,
            rights: selection.rights,
        })
    }

    async fn write_cases(
        &self,
        request: &ExportRequest,
        filter: &ExportFilter,
        selected: SelectedCases,
    ) -> Result<ExportReport, ExportError> {
        let mode = SelectionMode::from_filter(filter);
        let mut skipped_cases = selected.skipped;
        let parent = output_parent(&request.output_path)?;
        let mut temp = NamedTempFile::new_in(&parent)?;
        let mut writer = Writer::new(request.format, temp.as_file_mut())?;
        let mut exported_events = 0;
        let mut written = Vec::new();
        for case in selected.cases {
            if filter
                .limit
                .is_some_and(|max| written.len() >= max as usize)
            {
                break;
            }
            let data = self.load(&case).await?;
            if self.is_repo_vetoed(data.card.repo_id.as_deref()) {
                match mode {
                    SelectionMode::Bulk => {
                        skipped_cases += 1;
                        continue;
                    }
                    SelectionMode::ExplicitIds => return Err(ExportError::RightsViolation),
                }
            }
            // Match select(): filter-excluded cases are omitted, not counted as skipped.
            if !filter.matches(data.card.repo_id.as_deref(), &data.card.outcome) {
                continue;
            }
            if !writer.accepts(&data.card) {
                skipped_cases += 1;
                continue;
            }
            let bytes = self.read(&case.events).await?;
            exported_events += writer.write(&data, bytes.as_ref())?;
            written.push(case);
        }
        writer.finish()?;
        temp.as_file().sync_all()?;
        for case in &written {
            let current = self.current_case(&case.id)?;
            let rev = self.verified_revision(request, filter, &current)?;
            if Selection::from_revision(&rev)? != *case {
                return Err(ExportError::RightsViolation);
            }
        }
        if output_parent(&request.output_path)? != parent {
            return Err(ExportError::Io("output directory changed".into()));
        }
        temp.persist(&request.output_path).map_err(|e| e.error)?;
        #[cfg(unix)]
        fs::File::open(&parent)?.sync_all()?;
        Ok(ExportReport {
            format: request.format,
            output_path: request.output_path.clone(),
            exported_cases: written.len(),
            exported_events,
            skipped_cases,
        })
    }
}

impl<I, V, K> VaultTrajectoryExporter<I, V, K>
where
    I: IndexReader + AsRef<ReadOnlySqliteIndex>,
    V: SanitizedVaultReader,
    K: SanitizedKeyRing,
{
    /// Exports the latest verified revisions. Bulk requests skip denied and unverified cases.
    /// Explicit IDs must all pass the access and verification checks, even beyond the limit.
    pub async fn export_report(
        &self,
        request: &ExportRequest,
    ) -> Result<ExportReport, ExportError> {
        validate(request, &self.filter)?;
        let selected = match SelectionMode::from_filter(&self.filter) {
            SelectionMode::Bulk => self.select_all(request)?,
            SelectionMode::ExplicitIds => {
                self.select_ids(request, &self.filter, self.filter.case_ids.iter())?
            }
        };
        self.write_cases(request, &self.filter, selected).await
    }

    fn select_all(&self, request: &ExportRequest) -> Result<SelectedCases, ExportError> {
        const PAGE: u32 = 500;
        let mut selected = SelectedCases::default();
        let mut seen = HashSet::new();
        let mut offset = 0u32;
        loop {
            let page = self.index.as_ref().list_cases_paged(PAGE, offset)?;
            let last = page.len() < PAGE as usize;
            for case in page {
                if seen.insert(case.case_id.clone()) {
                    self.select(
                        request,
                        &self.filter,
                        SelectionMode::Bulk,
                        &case,
                        &mut selected,
                    )?;
                }
            }
            if last {
                break;
            }
            offset = offset
                .checked_add(PAGE)
                .ok_or(ExportError::InvalidTrajectory("case count"))?;
        }
        selected.cases.sort_unstable_by(|a, b| a.id.cmp(&b.id));
        Ok(selected)
    }
}

impl<I, V, K> TrajectoryExporter for VaultTrajectoryExporter<I, V, K>
where
    I: IndexReader + AsRef<ReadOnlySqliteIndex>,
    V: SanitizedVaultReader,
    K: SanitizedKeyRing,
{
    fn export<'a>(
        &'a self,
        request: &'a ExportRequest,
    ) -> BoxFuture<'a, Result<usize, ExportError>> {
        Box::pin(async move { Ok(self.export_report(request).await?.exported_cases) })
    }
}
