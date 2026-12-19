use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::Mutex;

use rusqlite::{
    Connection, OpenFlags, OptionalExtension, TransactionBehavior, params, types::Value as SqlValue,
};
use tv_spec::{
    ArtifactState, Blake3Digest, CaseCard, CaseId, Classification, DataRights, HexDigest64,
    LinkConfidence, RevisionNumber, SafeRelPath, Sensitivity, SnapshotId, TransitionGuards,
    check_state_transition,
};

use crate::schema::{configure_pragmas, init_schema};
use crate::{
    DistilledRevisionWrite, IndexError, IndexReader, IndexWriter, IndexedCaseSummary,
    IndexedRevisionRecord, SearchHit, SearchQuery,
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

pub struct SqliteIndex {
    conn: Mutex<Connection>,
    read_only: bool,
}

impl std::fmt::Debug for SqliteIndex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SqliteIndex")
            .field("read_only", &self.read_only)
            .finish_non_exhaustive()
    }
}

fn data_rights_to_str(dr: DataRights) -> &'static str {
    match dr {
        DataRights::OwnOpen => "own_open",
        DataRights::OwnPrivate => "own_private",
        DataRights::ClientNda => "client_nda",
    }
}

fn str_to_data_rights(raw: &str) -> Result<DataRights, IndexError> {
    match raw {
        "own_open" => Ok(DataRights::OwnOpen),
        "own_private" => Ok(DataRights::OwnPrivate),
        "client_nda" => Ok(DataRights::ClientNda),
        other => Err(IndexError::Storage(format!("invalid data_rights: {other}"))),
    }
}

fn sensitivity_to_str(s: Sensitivity) -> &'static str {
    match s {
        Sensitivity::Normal => "normal",
        Sensitivity::Secret => "secret",
    }
}

fn str_to_sensitivity(raw: &str) -> Result<Sensitivity, IndexError> {
    match raw {
        "normal" => Ok(Sensitivity::Normal),
        "secret" => Ok(Sensitivity::Secret),
        other => Err(IndexError::Storage(format!("invalid sensitivity: {other}"))),
    }
}

fn link_conf_to_str(lc: LinkConfidence) -> &'static str {
    match lc {
        LinkConfidence::Exact => "exact",
        LinkConfidence::Heuristic => "heuristic",
    }
}

fn str_to_link_conf(raw: &str) -> Result<LinkConfidence, IndexError> {
    match raw {
        "exact" => Ok(LinkConfidence::Exact),
        "heuristic" => Ok(LinkConfidence::Heuristic),
        other => Err(IndexError::Storage(format!(
            "invalid link_confidence: {other}"
        ))),
    }
}

fn str_to_state(raw: &str) -> Result<ArtifactState, IndexError> {
    ArtifactState::ALL
        .into_iter()
        .find(|st| st.as_str() == raw)
        .ok_or_else(|| IndexError::Storage(format!("invalid state: {raw}")))
}

fn build_fts_match_expr(raw: &str) -> Option<String> {
    let terms: Vec<String> = raw
        .split_whitespace()
        .filter_map(|word| {
            let cleaned = word.replace('"', "");
            if cleaned.is_empty() {
                None
            } else {
                Some(format!("\"{cleaned}\""))
            }
        })
        .collect();
    if terms.is_empty() {
        None
    } else {
        Some(terms.join(" AND "))
    }
}

fn upsert_fts_row(
    conn: &Connection,
    case_id: &CaseId,
    classification: Classification,
    card: &CaseCard,
    sanitized_excerpt: &str,
) -> Result<(), IndexError> {
    let map_err = |e: rusqlite::Error| IndexError::Storage(e.to_string());
    conn.execute(
        "DELETE FROM cases_fts WHERE case_id = ?1",
        [case_id.as_str()],
    )
    .map_err(map_err)?;
    if classification.is_vault_only() {
        return Ok(());
    }
    let what_worked = card.what_worked.join("\n");
    let dead_ends = card.dead_ends.join("\n");
    let error_tags = card.error_tags.join(" ");
    conn.execute(
        "INSERT INTO cases_fts (case_id, title, goal, what_worked, dead_ends, error_tags, sanitized_excerpt) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            case_id.as_str(),
            &card.title,
            &card.goal,
            what_worked,
            dead_ends,
            error_tags,
            sanitized_excerpt
        ],
    )
    .map_err(map_err)?;
    Ok(())
}

fn parse_sanitized_objects(raw: &str) -> Result<BTreeMap<SafeRelPath, Blake3Digest>, IndexError> {
    let map: BTreeMap<String, String> = serde_json::from_str(raw)
        .map_err(|e| IndexError::Storage(format!("parse sanitized_objects_json: {e}")))?;
    let mut out = BTreeMap::new();
    for (k, v) in map {
        out.insert(SafeRelPath::parse(k)?, Blake3Digest::parse(v)?);
    }
    Ok(out)
}

impl SqliteIndex {
    pub fn open(db_path: &Path) -> Result<Self, IndexError> {
        if let Some(parent) = db_path.parent() {
            if let Ok(meta) = fs::symlink_metadata(parent)
                && meta.file_type().is_symlink()
            {
                return Err(IndexError::Storage(
                    "index parent directory must not be a symlink".to_owned(),
                ));
            }
            fs::create_dir_all(parent)
                .map_err(|e| IndexError::Storage(format!("create index dir: {e}")))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(parent, fs::Permissions::from_mode(0o700))
                    .map_err(|e| IndexError::Storage(format!("chmod index dir 0700: {e}")))?;
            }
        }
        if let Ok(meta) = fs::symlink_metadata(db_path)
            && meta.file_type().is_symlink()
        {
            return Err(IndexError::Storage(
                "index sqlite path must not be a symlink".to_owned(),
            ));
        }
        let conn = Connection::open_with_flags(
            db_path,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|e| IndexError::Storage(format!("open index sqlite: {e}")))?;
        configure_pragmas(&conn, false)?;
        init_schema(&conn)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(db_path, fs::Permissions::from_mode(0o600))
                .map_err(|e| IndexError::Storage(format!("chmod index sqlite 0600: {e}")))?;
        }
        Ok(Self {
            conn: Mutex::new(conn),
            read_only: false,
        })
    }

    pub fn open_readonly(db_path: &Path) -> Result<Self, IndexError> {
        if let Some(parent) = db_path.parent() {
            let parent_meta = fs::symlink_metadata(parent)
                .map_err(|e| IndexError::Storage(format!("stat index parent dir: {e}")))?;
            if parent_meta.file_type().is_symlink() || !parent_meta.is_dir() {
                return Err(IndexError::Storage(
                    "index parent directory must be a non-symlink directory".to_owned(),
                ));
            }
        }
        let meta = fs::symlink_metadata(db_path)
            .map_err(|e| IndexError::Storage(format!("stat index sqlite: {e}")))?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(IndexError::Storage(
                "index sqlite path must be a regular non-symlink file".to_owned(),
            ));
        }
        let conn = Connection::open_with_flags(
            db_path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|e| IndexError::Storage(format!("open readonly index sqlite: {e}")))?;
        configure_pragmas(&conn, true)?;
        Ok(Self {
            conn: Mutex::new(conn),
            read_only: true,
        })
    }

    fn lock_conn(&self) -> Result<std::sync::MutexGuard<'_, Connection>, IndexError> {
        self.conn
            .lock()
            .map_err(|_| IndexError::Storage("index mutex poisoned".to_owned()))
    }

    pub fn integrity_check(&self) -> Result<bool, IndexError> {
        let conn = self.lock_conn()?;
        let res: String = conn
            .query_row("PRAGMA integrity_check", [], |r| r.get(0))
            .map_err(|e| IndexError::Storage(e.to_string()))?;
        Ok(res.eq_ignore_ascii_case("ok"))
    }

    pub fn stats(&self) -> Result<IndexStats, IndexError> {
        let conn = self.lock_conn()?;
        let map_err = |e: rusqlite::Error| IndexError::Storage(e.to_string());
        let total_cases: i64 = conn
            .query_row("SELECT COUNT(*) FROM cases", [], |r| r.get(0))
            .map_err(map_err)?;
        let vault_only_cases: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM cases WHERE data_rights = 'client_nda' OR sensitivity = 'secret'",
                [],
                |r| r.get(0),
            )
            .map_err(map_err)?;
        let total_revisions: i64 = conn
            .query_row("SELECT COUNT(*) FROM revisions", [], |r| r.get(0))
            .map_err(map_err)?;
        let verified_revisions: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM revisions WHERE state IN ('restored_verified', 'replicated_secondary', 'cleanup_eligible', 'quarantined', 'cleaned')",
                [],
                |r| r.get(0),
            )
            .map_err(map_err)?;
        let total_u = u64::try_from(total_cases).unwrap_or(0);
        let vo_u = u64::try_from(vault_only_cases).unwrap_or(0);
        Ok(IndexStats {
            total_cases: total_u,
            searchable_cases: total_u.saturating_sub(vo_u),
            vault_only_cases: vo_u,
            total_revisions: u64::try_from(total_revisions).unwrap_or(0),
            verified_revisions: u64::try_from(verified_revisions).unwrap_or(0),
        })
    }

    pub fn list_cases(&self, limit: u32) -> Result<Vec<IndexedCaseSummary>, IndexError> {
        let conn = self.lock_conn()?;
        let map_err = |e: rusqlite::Error| IndexError::Storage(e.to_string());
        let mut stmt = conn
            .prepare(
                "SELECT case_id, latest_revision, data_rights, sensitivity, link_confidence, \
                 repo_id, outcome, title, updated_at \
                 FROM cases ORDER BY updated_at DESC, case_id ASC LIMIT ?1",
            )
            .map_err(map_err)?;
        let rows = stmt
            .query_map([i64::from(limit.clamp(1, 500))], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, u32>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, Option<String>>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, String>(7)?,
                    r.get::<_, String>(8)?,
                ))
            })
            .map_err(map_err)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(map_err)?;

        let mut out = Vec::with_capacity(rows.len());
        for (cid, rev, dr, sens, lc, repo_id, outcome, title, updated_at) in rows {
            out.push(IndexedCaseSummary {
                case_id: CaseId::parse(cid)?,
                latest_revision: RevisionNumber::new(rev)?,
                classification: Classification::new(
                    str_to_data_rights(&dr)?,
                    str_to_sensitivity(&sens)?,
                ),
                link_confidence: str_to_link_conf(&lc)?,
                repo_id,
                outcome,
                title,
                updated_at,
            });
        }
        Ok(out)
    }

    pub fn list_all_revisions(&self) -> Result<Vec<IndexedRevisionSummary>, IndexError> {
        let conn = self.lock_conn()?;
        let map_err = |e: rusqlite::Error| IndexError::Storage(e.to_string());
        let mut stmt = conn
            .prepare(
                "SELECT case_id, revision, link_confidence FROM revisions \
                 ORDER BY case_id ASC, revision ASC",
            )
            .map_err(map_err)?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, u32>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })
            .map_err(map_err)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(map_err)?;
        let mut out = Vec::with_capacity(rows.len());
        for (cid, rev, lc) in rows {
            out.push(IndexedRevisionSummary {
                case_id: CaseId::parse(cid)?,
                revision: RevisionNumber::new(rev)?,
                link_confidence: str_to_link_conf(&lc)?,
            });
        }
        Ok(out)
    }

    pub fn list_artifacts(
        &self,
        case_id: &CaseId,
        revision: RevisionNumber,
    ) -> Result<Vec<IndexedArtifactRecord>, IndexError> {
        let conn = self.lock_conn()?;
        let map_err = |e: rusqlite::Error| IndexError::Storage(e.to_string());
        let mut stmt = conn
            .prepare(
                "SELECT artifact_id, source, storage_kind, source_path, raw_sha256, size_bytes, state \
                 FROM artifacts WHERE case_id = ?1 AND revision = ?2 ORDER BY artifact_id ASC",
            )
            .map_err(map_err)?;
        let rows = stmt
            .query_map(params![case_id.as_str(), revision.get()], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, i64>(5)?,
                    r.get::<_, String>(6)?,
                ))
            })
            .map_err(map_err)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(map_err)?;

        let mut out = Vec::with_capacity(rows.len());
        for (artifact_id, source, storage_kind, source_path, raw_sha256, size_bytes, state) in rows
        {
            out.push(IndexedArtifactRecord {
                artifact_id,
                case_id: case_id.clone(),
                revision,
                source,
                storage_kind,
                source_path,
                raw_sha256: HexDigest64::parse("sha256", raw_sha256)?,
                size_bytes: u64::try_from(size_bytes).unwrap_or(0),
                state: str_to_state(&state)?,
            });
        }
        Ok(out)
    }

    pub fn get_revision_state(
        &self,
        case_id: &CaseId,
        revision: RevisionNumber,
    ) -> Result<Option<ArtifactState>, IndexError> {
        let conn = self.lock_conn()?;
        let raw: Option<String> = conn
            .query_row(
                "SELECT state FROM revisions WHERE case_id = ?1 AND revision = ?2",
                params![case_id.as_str(), revision.get()],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| IndexError::Storage(e.to_string()))?;
        raw.map(|s| str_to_state(&s)).transpose()
    }

    pub fn update_sanitized_objects(
        &self,
        case_id: &CaseId,
        revision: RevisionNumber,
        objects: &BTreeMap<SafeRelPath, Blake3Digest>,
    ) -> Result<(), IndexError> {
        if self.read_only {
            return Err(IndexError::ReadOnly);
        }
        let conn = self.lock_conn()?;
        let json = serde_json::to_string(objects)
            .map_err(|e| IndexError::Storage(format!("serialize sanitized objects: {e}")))?;
        let changed = conn
            .execute(
                "UPDATE revisions SET sanitized_objects_json = ?1 WHERE case_id = ?2 AND revision = ?3",
                params![json, case_id.as_str(), revision.get()],
            )
            .map_err(|e| IndexError::Storage(e.to_string()))?;
        if changed == 0 {
            return Err(IndexError::NotFound(format!(
                "{} rev-{}",
                case_id.as_str(),
                revision.get()
            )));
        }
        Ok(())
    }

    pub fn record_verification_metadata(
        &self,
        case_id: &CaseId,
        revision: RevisionNumber,
        snapshot_id: &SnapshotId,
        verified_at: &str,
    ) -> Result<(), IndexError> {
        if self.read_only {
            return Err(IndexError::ReadOnly);
        }
        let conn = self.lock_conn()?;
        let changed = conn
            .execute(
                "UPDATE revisions SET snapshot_id = ?1, verified_at = ?2 \
                 WHERE case_id = ?3 AND revision = ?4",
                params![
                    snapshot_id.as_str(),
                    verified_at,
                    case_id.as_str(),
                    revision.get(),
                ],
            )
            .map_err(|e| IndexError::Storage(e.to_string()))?;
        if changed == 0 {
            return Err(IndexError::NotFound(format!(
                "{} rev-{}",
                case_id.as_str(),
                revision.get()
            )));
        }
        Ok(())
    }

    pub fn get_card_json(&self, case_id: &CaseId) -> Result<Option<String>, IndexError> {
        let conn = self.lock_conn()?;
        conn.query_row(
            "SELECT card_json FROM cases WHERE case_id = ?1",
            [case_id.as_str()],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| IndexError::Storage(e.to_string()))
    }
}

fn push_common_filters(query: &SearchQuery, clauses: &mut Vec<String>, values: &mut Vec<SqlValue>) {
    clauses.push("c.data_rights != 'client_nda'".to_owned());
    clauses.push("c.sensitivity != 'secret'".to_owned());
    if let Some(repo) = query.repo_id.as_deref().filter(|s| !s.is_empty()) {
        values.push(SqlValue::Text(repo.to_owned()));
        clauses.push(format!("c.repo_id = ?{}", values.len()));
    }
    if let Some(outcome) = query.outcome.as_deref().filter(|s| !s.is_empty()) {
        values.push(SqlValue::Text(outcome.to_owned()));
        clauses.push(format!("c.outcome = ?{}", values.len()));
    }
    if let Some(tag) = query.error_tag.as_deref().filter(|s| !s.is_empty()) {
        values.push(SqlValue::Text(tag.to_owned()));
        clauses.push(format!(
            "EXISTS (SELECT 1 FROM json_each(c.error_tags_json) WHERE value = ?{})",
            values.len()
        ));
    }
    if let Some(from) = query.date_from.as_deref().filter(|s| !s.is_empty()) {
        values.push(SqlValue::Text(from.to_owned()));
        clauses.push(format!("c.updated_at >= ?{}", values.len()));
    }
    if let Some(to) = query.date_to.as_deref().filter(|s| !s.is_empty()) {
        values.push(SqlValue::Text(to.to_owned()));
        clauses.push(format!("c.updated_at <= ?{}", values.len()));
    }
}

impl IndexReader for SqliteIndex {
    fn search_fts(&self, query: &SearchQuery) -> Result<Vec<SearchHit>, IndexError> {
        let conn = self.lock_conn()?;
        let map_err = |e: rusqlite::Error| IndexError::Storage(e.to_string());
        let limit = i64::from(query.limit.clamp(1, 100));

        let mut clauses = Vec::new();
        let mut values: Vec<SqlValue> = Vec::new();
        let fts_expr = build_fts_match_expr(&query.query);

        let sql = if let Some(expr) = fts_expr {
            values.push(SqlValue::Text(expr));
            clauses.push(format!("cases_fts MATCH ?{}", values.len()));
            push_common_filters(query, &mut clauses, &mut values);
            values.push(SqlValue::Integer(limit));
            format!(
                "SELECT c.case_id, c.latest_revision, c.title, c.repo_id, c.outcome, \
                 c.link_confidence, c.error_tags_json, \
                 snippet(cases_fts, -1, '[', ']', '...', 16), c.updated_at \
                 FROM cases_fts JOIN cases c ON c.case_id = cases_fts.case_id \
                 WHERE {} \
                 ORDER BY bm25(cases_fts), c.updated_at DESC \
                 LIMIT ?{}",
                clauses.join(" AND "),
                values.len()
            )
        } else {
            push_common_filters(query, &mut clauses, &mut values);
            values.push(SqlValue::Integer(limit));
            format!(
                "SELECT c.case_id, c.latest_revision, c.title, c.repo_id, c.outcome, \
                 c.link_confidence, c.error_tags_json, \
                 substr(c.sanitized_excerpt, 1, 160), c.updated_at \
                 FROM cases c \
                 WHERE {} \
                 ORDER BY c.updated_at DESC, c.case_id ASC \
                 LIMIT ?{}",
                clauses.join(" AND "),
                values.len()
            )
        };

        let mut stmt = conn.prepare(&sql).map_err(map_err)?;
        let rows = stmt
            .query_map(rusqlite::params_from_iter(values), |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, u32>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, Option<String>>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, String>(7)?,
                    r.get::<_, String>(8)?,
                ))
            })
            .map_err(map_err)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(map_err)?;

        let mut hits = Vec::with_capacity(rows.len());
        for (cid, rev, title, repo_id, outcome, lc, tags_json, snippet, updated_at) in rows {
            let error_tags: Vec<String> = serde_json::from_str(&tags_json).unwrap_or_default();
            hits.push(SearchHit {
                case_id: CaseId::parse(cid)?,
                revision: RevisionNumber::new(rev)?,
                title,
                repo_id,
                outcome,
                link_confidence: str_to_link_conf(&lc)?,
                error_tags,
                snippet,
                updated_at,
            });
        }
        Ok(hits)
    }

    fn get_case(&self, case_id: &CaseId) -> Result<Option<IndexedCaseSummary>, IndexError> {
        let conn = self.lock_conn()?;
        let row = conn
            .query_row(
                "SELECT latest_revision, data_rights, sensitivity, link_confidence, \
                 repo_id, outcome, title, updated_at FROM cases WHERE case_id = ?1",
                [case_id.as_str()],
                |r| {
                    Ok((
                        r.get::<_, u32>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, Option<String>>(4)?,
                        r.get::<_, String>(5)?,
                        r.get::<_, String>(6)?,
                        r.get::<_, String>(7)?,
                    ))
                },
            )
            .optional()
            .map_err(|e| IndexError::Storage(e.to_string()))?;

        let Some((rev, dr, sens, lc, repo_id, outcome, title, updated_at)) = row else {
            return Ok(None);
        };
        Ok(Some(IndexedCaseSummary {
            case_id: case_id.clone(),
            latest_revision: RevisionNumber::new(rev)?,
            classification: Classification::new(
                str_to_data_rights(&dr)?,
                str_to_sensitivity(&sens)?,
            ),
            link_confidence: str_to_link_conf(&lc)?,
            repo_id,
            outcome,
            title,
            updated_at,
        }))
    }

    fn get_revision(
        &self,
        case_id: &CaseId,
        revision: Option<RevisionNumber>,
    ) -> Result<Option<IndexedRevisionRecord>, IndexError> {
        let conn = self.lock_conn()?;
        let map_err = |e: rusqlite::Error| IndexError::Storage(e.to_string());
        let target_rev = if let Some(r) = revision {
            r.get()
        } else {
            let latest: Option<u32> = conn
                .query_row(
                    "SELECT latest_revision FROM cases WHERE case_id = ?1",
                    [case_id.as_str()],
                    |r| r.get(0),
                )
                .optional()
                .map_err(map_err)?;
            let Some(r) = latest else {
                return Ok(None);
            };
            r
        };

        let row = conn
            .query_row(
                "SELECT r.data_rights, r.sensitivity, c.data_rights, c.sensitivity, \
                 r.link_confidence, r.snapshot_id, r.manifest_sha256, r.verified_at, \
                 r.sanitized_objects_json \
                 FROM revisions r JOIN cases c ON c.case_id = r.case_id \
                 WHERE r.case_id = ?1 AND r.revision = ?2",
                params![case_id.as_str(), target_rev],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, Option<String>>(5)?,
                        r.get::<_, String>(6)?,
                        r.get::<_, Option<String>>(7)?,
                        r.get::<_, String>(8)?,
                    ))
                },
            )
            .optional()
            .map_err(map_err)?;

        let Some((r_dr, r_sens, c_dr, c_sens, lc, snap, msha, verified_at, san_json)) = row else {
            return Ok(None);
        };
        let rev_class =
            Classification::new(str_to_data_rights(&r_dr)?, str_to_sensitivity(&r_sens)?);
        let case_class =
            Classification::new(str_to_data_rights(&c_dr)?, str_to_sensitivity(&c_sens)?);
        let effective_class = case_class.ratchet(rev_class);
        let snapshot_id = snap.map(SnapshotId::parse).transpose()?;
        Ok(Some(IndexedRevisionRecord {
            case_id: case_id.clone(),
            revision: RevisionNumber::new(target_rev)?,
            classification: effective_class,
            link_confidence: str_to_link_conf(&lc)?,
            snapshot_id,
            manifest_sha256: HexDigest64::parse("sha256", msha)?,
            verified_at,
            sanitized_objects: parse_sanitized_objects(&san_json)?,
        }))
    }
}

fn upsert_case_row(
    tx: &rusqlite::Transaction<'_>,
    write: &DistilledRevisionWrite,
    effective: Classification,
    is_latest: bool,
) -> Result<(), IndexError> {
    let map_err = |e: rusqlite::Error| IndexError::Storage(e.to_string());
    let case_id = write.manifest.case_id();
    let rev = write.manifest.revision();
    if !is_latest {
        tx.execute(
            "UPDATE cases SET data_rights = ?1, sensitivity = ?2 WHERE case_id = ?3",
            params![
                data_rights_to_str(effective.data_rights()),
                sensitivity_to_str(effective.sensitivity()),
                case_id.as_str(),
            ],
        )
        .map_err(map_err)?;
        return Ok(());
    }
    let card_json = serde_json::to_string(&write.card)
        .map_err(|e| IndexError::Storage(format!("serialize card_json: {e}")))?;
    let error_tags_json = serde_json::to_string(&write.card.error_tags)
        .map_err(|e| IndexError::Storage(format!("serialize error_tags_json: {e}")))?;
    tx.execute(
        "INSERT INTO cases (case_id, latest_revision, data_rights, sensitivity, \
         link_confidence, repo_id, outcome, title, created_at, updated_at, \
         card_json, error_tags_json, sanitized_excerpt) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13) \
         ON CONFLICT(case_id) DO UPDATE SET \
             latest_revision = excluded.latest_revision, \
             data_rights = excluded.data_rights, \
             sensitivity = excluded.sensitivity, \
             link_confidence = excluded.link_confidence, \
             repo_id = excluded.repo_id, \
             outcome = excluded.outcome, \
             title = excluded.title, \
             updated_at = excluded.updated_at, \
             card_json = excluded.card_json, \
             error_tags_json = excluded.error_tags_json, \
             sanitized_excerpt = excluded.sanitized_excerpt",
        params![
            case_id.as_str(),
            rev.get(),
            data_rights_to_str(effective.data_rights()),
            sensitivity_to_str(effective.sensitivity()),
            link_conf_to_str(write.manifest.link_confidence()),
            write.manifest.project().repo_id.as_deref(),
            &write.card.outcome,
            &write.card.title,
            &write.created_at,
            &write.updated_at,
            card_json,
            error_tags_json,
            &write.sanitized_excerpt,
        ],
    )
    .map_err(map_err)?;
    Ok(())
}

fn insert_revision_and_artifacts(
    tx: &rusqlite::Transaction<'_>,
    write: &DistilledRevisionWrite,
    effective: Classification,
) -> Result<(), IndexError> {
    let map_err = |e: rusqlite::Error| IndexError::Storage(e.to_string());
    let case_id = write.manifest.case_id();
    let rev = write.manifest.revision();
    let san_objects: BTreeMap<&SafeRelPath, &Blake3Digest> = write
        .manifest
        .files_blake3()
        .iter()
        .filter(|(rel, _)| rel.is_agent_readable_layer())
        .collect();
    let san_json = serde_json::to_string(&san_objects)
        .map_err(|e| IndexError::Storage(format!("serialize sanitized objects: {e}")))?;

    tx.execute(
        "INSERT INTO revisions (case_id, revision, data_rights, sensitivity, \
         link_confidence, state, snapshot_id, manifest_sha256, verified_at, \
         sanitized_objects_json, created_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL, ?7, NULL, ?8, ?9)",
        params![
            case_id.as_str(),
            rev.get(),
            data_rights_to_str(effective.data_rights()),
            sensitivity_to_str(effective.sensitivity()),
            link_conf_to_str(write.manifest.link_confidence()),
            ArtifactState::Distilled.as_str(),
            write.manifest_sha256.as_str(),
            san_json,
            &write.created_at,
        ],
    )
    .map_err(map_err)?;

    for art in write.manifest.artifacts() {
        tx.execute(
            "INSERT INTO artifacts (artifact_id, case_id, revision, source, storage_kind, \
             source_path, raw_sha256, size_bytes, state) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                &art.artifact_id,
                case_id.as_str(),
                rev.get(),
                &art.source,
                &art.storage_kind,
                &art.source_path,
                art.raw_sha256.as_str(),
                i64::try_from(art.size_bytes).unwrap_or(i64::MAX),
                ArtifactState::Distilled.as_str(),
            ],
        )
        .map_err(map_err)?;
    }
    Ok(())
}

impl IndexWriter for SqliteIndex {
    fn record_distilled_revision(
        &self,
        write: &DistilledRevisionWrite,
    ) -> Result<Classification, IndexError> {
        if self.read_only {
            return Err(IndexError::ReadOnly);
        }
        let mut conn = self.lock_conn()?;
        let map_err = |e: rusqlite::Error| IndexError::Storage(e.to_string());
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_err)?;

        let case_id = write.manifest.case_id();
        let rev = write.manifest.revision();
        let exists: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM revisions WHERE case_id = ?1 AND revision = ?2",
                params![case_id.as_str(), rev.get()],
                |r| r.get(0),
            )
            .map_err(map_err)?;
        if exists > 0 {
            return Err(IndexError::ImmutableRevision(format!(
                "{} rev-{} already recorded",
                case_id.as_str(),
                rev.get()
            )));
        }

        let prev_case: Option<(u32, String, String)> = tx
            .query_row(
                "SELECT latest_revision, data_rights, sensitivity FROM cases WHERE case_id = ?1",
                [case_id.as_str()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(map_err)?;

        let incoming = write.manifest.classification();
        let (prev_latest, effective) = if let Some((latest, dr, sens)) = prev_case {
            let prev = Classification::new(str_to_data_rights(&dr)?, str_to_sensitivity(&sens)?);
            (Some(latest), prev.ratchet(incoming))
        } else {
            (None, incoming)
        };

        let is_latest = prev_latest.is_none_or(|latest| rev.get() >= latest);
        upsert_case_row(&tx, write, effective, is_latest)?;
        insert_revision_and_artifacts(&tx, write, effective)?;
        tx.execute(
            "UPDATE revisions SET data_rights = ?1, sensitivity = ?2 WHERE case_id = ?3",
            params![
                data_rights_to_str(effective.data_rights()),
                sensitivity_to_str(effective.sensitivity()),
                case_id.as_str(),
            ],
        )
        .map_err(map_err)?;

        if effective.is_vault_only() {
            tx.execute(
                "DELETE FROM cases_fts WHERE case_id = ?1",
                [case_id.as_str()],
            )
            .map_err(map_err)?;
        } else if is_latest {
            upsert_fts_row(
                &tx,
                case_id,
                effective,
                &write.card,
                &write.sanitized_excerpt,
            )?;
        }
        tx.commit().map_err(map_err)?;
        Ok(effective)
    }

    fn ratchet_classification(
        &self,
        case_id: &CaseId,
        incoming: Classification,
    ) -> Result<Classification, IndexError> {
        if self.read_only {
            return Err(IndexError::ReadOnly);
        }
        let mut conn = self.lock_conn()?;
        let map_err = |e: rusqlite::Error| IndexError::Storage(e.to_string());
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_err)?;
        let prev: Option<(String, String)> = tx
            .query_row(
                "SELECT data_rights, sensitivity FROM cases WHERE case_id = ?1",
                [case_id.as_str()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(map_err)?;
        let Some((dr, sens)) = prev else {
            return Err(IndexError::NotFound(case_id.as_str().to_owned()));
        };
        let effective = Classification::new(str_to_data_rights(&dr)?, str_to_sensitivity(&sens)?)
            .ratchet(incoming);
        tx.execute(
            "UPDATE cases SET data_rights = ?1, sensitivity = ?2 WHERE case_id = ?3",
            params![
                data_rights_to_str(effective.data_rights()),
                sensitivity_to_str(effective.sensitivity()),
                case_id.as_str(),
            ],
        )
        .map_err(map_err)?;
        tx.execute(
            "UPDATE revisions SET data_rights = ?1, sensitivity = ?2 WHERE case_id = ?3",
            params![
                data_rights_to_str(effective.data_rights()),
                sensitivity_to_str(effective.sensitivity()),
                case_id.as_str(),
            ],
        )
        .map_err(map_err)?;
        if effective.is_vault_only() {
            tx.execute(
                "DELETE FROM cases_fts WHERE case_id = ?1",
                [case_id.as_str()],
            )
            .map_err(map_err)?;
        }
        tx.commit().map_err(map_err)?;
        Ok(effective)
    }

    fn transition_revision_state(
        &self,
        case_id: &CaseId,
        revision: RevisionNumber,
        target: ArtifactState,
        guards: TransitionGuards,
    ) -> Result<(), IndexError> {
        if self.read_only {
            return Err(IndexError::ReadOnly);
        }
        let mut conn = self.lock_conn()?;
        let map_err = |e: rusqlite::Error| IndexError::Storage(e.to_string());
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_err)?;
        let current_str: Option<String> = tx
            .query_row(
                "SELECT state FROM revisions WHERE case_id = ?1 AND revision = ?2",
                params![case_id.as_str(), revision.get()],
                |r| r.get(0),
            )
            .optional()
            .map_err(map_err)?;
        let Some(curr_s) = current_str else {
            return Err(IndexError::NotFound(format!(
                "{} rev-{}",
                case_id.as_str(),
                revision.get()
            )));
        };
        let current = str_to_state(&curr_s)?;
        check_state_transition(current, target, guards)?;
        let next_s = target.as_str();

        tx.execute(
            "UPDATE revisions SET state = ?1 WHERE case_id = ?2 AND revision = ?3",
            params![next_s, case_id.as_str(), revision.get()],
        )
        .map_err(map_err)?;
        tx.execute(
            "UPDATE artifacts SET state = ?1 WHERE case_id = ?2 AND revision = ?3",
            params![next_s, case_id.as_str(), revision.get()],
        )
        .map_err(map_err)?;
        tx.commit().map_err(map_err)?;
        Ok(())
    }
}
