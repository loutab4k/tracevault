use rusqlite::{OptionalExtension, Row, params, params_from_iter};
use tv_spec::{
    ArtifactState, CaseId, DataRights, HexDigest64, LinkConfidence, RevisionNumber, SnapshotId,
};

use super::{ReadOnlySqliteIndex, SqliteIndex, classification, str_to_link_conf, str_to_state};
use crate::schema::EFFECTIVE_POLICY;
use crate::{
    IndexError, IndexReader, IndexedCaseSummary, IndexedRevisionRecord, SearchHit, SearchQuery,
    SearchableCardRecord, SearchableCardSource,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexedArtifactRecord {
    pub artifact_id: String,
    pub case_id: CaseId,
    pub revision: RevisionNumber,
    pub source: String,
    pub storage_kind: String,
    pub source_path: String,
    pub raw_sha256: HexDigest64,
    pub size_bytes: u64,
    pub state: ArtifactState,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexedRevisionSummary {
    pub case_id: CaseId,
    pub revision: RevisionNumber,
    pub link_confidence: LinkConfidence,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexStats {
    pub total_cases: u64,
    pub searchable_cases: u64,
    pub vault_only_cases: u64,
    pub total_revisions: u64,
    pub verified_revisions: u64,
}

fn case_summaries(selection: &str) -> String {
    format!(
        "SELECT c.case_id, c.latest_revision, {EFFECTIVE_POLICY},
                    c.link_confidence, c.repo_id, c.outcome, c.title, c.updated_at,
                    c.latest_verified_revision, r.state, c.benchmark_candidate,
                    c.parent_session_id
             FROM (SELECT case_id, latest_revision, data_rights, sensitivity, allow_export,
                          benchmark_candidate, parent_session_id,
                          link_confidence, repo_id, outcome, title, updated_at, latest_verified_revision
                   FROM cases {selection}) c
             JOIN revisions r ON r.case_id = c.case_id AND r.revision = c.latest_revision
             JOIN revisions h ON h.case_id = c.case_id
             GROUP BY c.case_id ORDER BY c.updated_at DESC, c.case_id ASC"
    )
}

pub(super) const SEARCHABLE: &str =
    "c.data_rights IN ('own_open', 'own_private') AND c.sensitivity = 'normal'
     AND NOT EXISTS (SELECT 1 FROM revisions v WHERE v.case_id = c.case_id AND
        (v.data_rights NOT IN ('own_open', 'own_private') OR v.sensitivity != 'normal'
         OR v.original_data_rights NOT IN ('own_open', 'own_private') OR v.original_sensitivity != 'normal'
         OR (c.data_rights = 'own_open' AND
             (v.data_rights = 'own_private' OR v.original_data_rights = 'own_private'))))
     AND EXISTS (SELECT 1 FROM revisions v WHERE v.case_id = c.case_id AND v.revision = c.latest_revision)";

fn unsigned(row: &Row<'_>, column: usize) -> rusqlite::Result<u64> {
    let value: i64 = row.get(column)?;
    u64::try_from(value).map_err(|_| rusqlite::Error::IntegralValueOutOfRange(column, value))
}

fn case_summary(row: &Row<'_>) -> Result<IndexedCaseSummary, IndexError> {
    let effective = classification(row, 2)?;
    Ok(IndexedCaseSummary {
        case_id: CaseId::parse(row.get::<_, String>(0)?)?,
        latest_revision: RevisionNumber::new(row.get(1)?)?,
        latest_verified_revision: row.get(10)?,
        classification: effective,
        allow_export: !effective.is_vault_only() && row.get(4)?,
        benchmark_candidate: row.get(12)?,
        parent_session_id: if effective.is_vault_only() {
            None
        } else {
            row.get(13)?
        },
        state: str_to_state(&row.get::<_, String>(11)?)?,
        link_confidence: str_to_link_conf(&row.get::<_, String>(5)?)?,
        repo_id: row.get(6)?,
        outcome: row.get(7)?,
        title: if effective.is_vault_only() {
            "[vault_only]".into()
        } else {
            row.get(8)?
        },
        updated_at: row.get(9)?,
    })
}

fn revision_record(row: &Row<'_>) -> Result<IndexedRevisionRecord, IndexError> {
    let original_classification = classification(row, 5)?;
    let effective = classification(row, 2)?;
    Ok(IndexedRevisionRecord {
        case_id: CaseId::parse(row.get::<_, String>(0)?)?,
        revision: RevisionNumber::new(row.get(1)?)?,
        classification: effective,
        original_classification,
        allow_export: !effective.is_vault_only() && row.get(4)?,
        state: str_to_state(&row.get::<_, String>(7)?)?,
        link_confidence: str_to_link_conf(&row.get::<_, String>(8)?)?,
        snapshot_id: row
            .get::<_, Option<String>>(9)?
            .map(SnapshotId::parse)
            .transpose()?,
        manifest_sha256: HexDigest64::parse("sha256", row.get::<_, String>(10)?)?,
        verified_at: row.get(11)?,
        sanitized_objects: serde_json::from_str(&row.get::<_, String>(12)?)?,
    })
}

impl ReadOnlySqliteIndex {
    pub fn integrity_check(&self) -> Result<bool, IndexError> {
        let conn = self.lock_conn()?;
        let res: String = conn.query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
        Ok(res.eq_ignore_ascii_case("ok"))
    }

    pub fn stats(&self) -> Result<IndexStats, IndexError> {
        let conn = self.lock_conn()?;
        let sql = format!(
            "SELECT count(*), count(*) FILTER (WHERE effective_rights = 'client_nda'
                    OR effective_sensitivity = 'secret'),
                    COALESCE(SUM(revisions), 0), COALESCE(SUM(verified), 0)
             FROM (
                 SELECT {EFFECTIVE_POLICY}, count(h.revision) AS revisions,
                        count(*) FILTER (WHERE h.state IN ('restored_verified',
                          'replicated_secondary', 'cleanup_eligible', 'quarantined', 'cleaned')) AS verified
                 FROM cases c LEFT JOIN revisions h USING (case_id) GROUP BY c.case_id
             )"
        );
        Ok(conn.query_row(&sql, [], |row| {
            let total_cases = unsigned(row, 0)?;
            let vault_only_cases = unsigned(row, 1)?;
            Ok(IndexStats {
                total_cases,
                searchable_cases: total_cases - vault_only_cases,
                vault_only_cases,
                total_revisions: unsigned(row, 2)?,
                verified_revisions: unsigned(row, 3)?,
            })
        })?)
    }

    pub fn list_cases(&self, limit: u32) -> Result<Vec<IndexedCaseSummary>, IndexError> {
        self.list_cases_paged(limit, 0)
    }

    pub fn list_benchmark_cases(&self, limit: u32) -> Result<Vec<IndexedCaseSummary>, IndexError> {
        let conn = self.lock_conn()?;
        let sql = case_summaries(
            "WHERE benchmark_candidate = 1 ORDER BY updated_at DESC, case_id ASC LIMIT ?1",
        );
        conn.prepare(&sql)?
            .query_and_then([limit.clamp(1, 500)], case_summary)?
            .collect()
    }

    pub fn list_cases_paged(
        &self,
        limit: u32,
        offset: u32,
    ) -> Result<Vec<IndexedCaseSummary>, IndexError> {
        let conn = self.lock_conn()?;
        let sql = case_summaries("ORDER BY updated_at DESC, case_id ASC LIMIT ?1 OFFSET ?2");
        conn.prepare(&sql)?
            .query_and_then([limit.clamp(1, 500), offset], case_summary)?
            .collect()
    }

    pub fn list_all_revisions(&self) -> Result<Vec<IndexedRevisionSummary>, IndexError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT case_id, revision, link_confidence FROM revisions ORDER BY case_id, revision",
        )?;
        stmt.query_and_then([], |row| {
            Ok(IndexedRevisionSummary {
                case_id: CaseId::parse(row.get::<_, String>(0)?)?,
                revision: RevisionNumber::new(row.get(1)?)?,
                link_confidence: str_to_link_conf(&row.get::<_, String>(2)?)?,
            })
        })?
        .collect()
    }

    pub fn list_artifacts(
        &self,
        case_id: &CaseId,
        revision: RevisionNumber,
    ) -> Result<Vec<IndexedArtifactRecord>, IndexError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT artifact_id, source, storage_kind, source_path, raw_sha256, size_bytes, state
             FROM artifacts WHERE case_id = ?1 AND revision = ?2 ORDER BY artifact_id",
        )?;
        stmt.query_and_then(params![case_id.as_str(), revision.get()], |row| {
            Ok(IndexedArtifactRecord {
                artifact_id: row.get(0)?,
                case_id: case_id.clone(),
                revision,
                source: row.get(1)?,
                storage_kind: row.get(2)?,
                source_path: row.get(3)?,
                raw_sha256: HexDigest64::parse("sha256", row.get::<_, String>(4)?)?,
                size_bytes: unsigned(row, 5)?,
                state: str_to_state(&row.get::<_, String>(6)?)?,
            })
        })?
        .collect()
    }

    pub fn get_revision_state(
        &self,
        case_id: &CaseId,
        revision: RevisionNumber,
    ) -> Result<Option<ArtifactState>, IndexError> {
        let raw: Option<String> = self
            .lock_conn()?
            .query_row(
                "SELECT state FROM revisions WHERE case_id = ?1 AND revision = ?2",
                params![case_id.as_str(), revision.get()],
                |row| row.get(0),
            )
            .optional()?;
        raw.as_deref().map(str_to_state).transpose()
    }

    fn searchable_cards(
        &self,
        case_id: Option<&CaseId>,
        allowed_rights: Option<&[DataRights]>,
        repo_id: Option<&str>,
    ) -> Result<Vec<SearchableCardRecord>, IndexError> {
        let mut sql = format!("SELECT c.case_id, c.card_json FROM cases c WHERE {SEARCHABLE}");
        let mut values = Vec::new();
        if let Some(id) = case_id {
            sql.push_str(" AND c.case_id = ?");
            values.push(id.as_str());
        }
        if let Some(repo) = repo_id {
            sql.push_str(" AND c.repo_id = ?");
            values.push(repo);
        }
        if let Some(rights) = allowed_rights {
            if !rights.contains(&DataRights::OwnOpen) {
                sql.push_str(" AND c.data_rights != 'own_open'");
            }
            if !rights.contains(&DataRights::OwnPrivate) {
                sql.push_str(" AND c.data_rights != 'own_private'");
            }
        }
        sql.push_str(" ORDER BY c.case_id");
        self.lock_conn()?
            .prepare(&sql)?
            .query_and_then(params_from_iter(values), |row| {
                Ok(SearchableCardRecord {
                    case_id: CaseId::parse(row.get::<_, String>(0)?)?,
                    card_json: row.get(1)?,
                })
            })?
            .collect()
    }

    pub fn list_searchable_cards_json(&self) -> Result<Vec<(CaseId, String)>, IndexError> {
        Ok(self
            .list_searchable_cards(None, None)?
            .into_iter()
            .map(|r| (r.case_id, r.card_json))
            .collect())
    }

    pub fn get_searchable_card_json(&self, case_id: &CaseId) -> Result<Option<String>, IndexError> {
        Ok(self
            .get_searchable_card(case_id, None)?
            .map(|r| r.card_json))
    }
}

impl SearchableCardSource for ReadOnlySqliteIndex {
    fn list_searchable_cards(
        &self,
        allowed_rights: Option<&[DataRights]>,
        repo_id: Option<&str>,
    ) -> Result<Vec<SearchableCardRecord>, IndexError> {
        self.searchable_cards(None, allowed_rights, repo_id)
    }

    fn get_searchable_card(
        &self,
        case_id: &CaseId,
        allowed_rights: Option<&[DataRights]>,
    ) -> Result<Option<SearchableCardRecord>, IndexError> {
        Ok(self
            .searchable_cards(Some(case_id), allowed_rights, None)?
            .pop())
    }
}

impl SearchableCardSource for SqliteIndex {
    fn list_searchable_cards(
        &self,
        allowed_rights: Option<&[DataRights]>,
        repo_id: Option<&str>,
    ) -> Result<Vec<SearchableCardRecord>, IndexError> {
        self.inner.list_searchable_cards(allowed_rights, repo_id)
    }

    fn get_searchable_card(
        &self,
        case_id: &CaseId,
        allowed_rights: Option<&[DataRights]>,
    ) -> Result<Option<SearchableCardRecord>, IndexError> {
        self.inner.get_searchable_card(case_id, allowed_rights)
    }
}

impl IndexReader for ReadOnlySqliteIndex {
    fn search_fts(&self, query: &SearchQuery) -> Result<Vec<SearchHit>, IndexError> {
        self.search(query)
    }

    fn get_case(&self, case_id: &CaseId) -> Result<Option<IndexedCaseSummary>, IndexError> {
        self.lock_conn()?
            .prepare(&case_summaries("WHERE case_id = ?1"))?
            .query_and_then([case_id.as_str()], case_summary)?
            .next()
            .transpose()
    }

    fn get_revision(
        &self,
        case_id: &CaseId,
        revision: Option<RevisionNumber>,
    ) -> Result<Option<IndexedRevisionRecord>, IndexError> {
        let sql = format!(
            "SELECT r.case_id, r.revision, {EFFECTIVE_POLICY},
                    COALESCE(r.original_data_rights, r.data_rights),
                    COALESCE(r.original_sensitivity, r.sensitivity),
                    r.state, r.link_confidence, r.snapshot_id, r.manifest_sha256, r.verified_at,
                    r.sanitized_objects_json
             FROM cases c JOIN revisions r ON c.case_id = r.case_id
             JOIN revisions h ON h.case_id = c.case_id
             WHERE c.case_id = ?1 AND r.revision = COALESCE(?2, c.latest_revision)
             GROUP BY c.case_id"
        );
        let conn = self.lock_conn()?;
        conn.prepare(&sql)?
            .query_and_then(
                params![case_id.as_str(), revision.map(RevisionNumber::get)],
                revision_record,
            )?
            .next()
            .transpose()
    }
}

impl IndexReader for SqliteIndex {
    fn search_fts(&self, query: &SearchQuery) -> Result<Vec<SearchHit>, IndexError> {
        self.inner.search_fts(query)
    }

    fn get_case(&self, case_id: &CaseId) -> Result<Option<IndexedCaseSummary>, IndexError> {
        self.inner.get_case(case_id)
    }

    fn get_revision(
        &self,
        case_id: &CaseId,
        revision: Option<RevisionNumber>,
    ) -> Result<Option<IndexedRevisionRecord>, IndexError> {
        self.inner.get_revision(case_id, revision)
    }
}
