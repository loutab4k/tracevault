mod fts;
mod reader;
mod writer;

#[cfg(unix)]
use std::fs;
use std::path::Path;
use std::sync::Mutex;

use crate::IndexError;
use crate::directory::{MissingDirectory, checked_directory};
use crate::schema;
use rusqlite::{Connection, OpenFlags, Transaction, TransactionBehavior};
use tv_spec::{ArtifactState, Classification, DataRights, LinkConfidence, Sensitivity};

pub use reader::{IndexStats, IndexedArtifactRecord, IndexedRevisionSummary};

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

fn classification(row: &rusqlite::Row<'_>, start: usize) -> Result<Classification, IndexError> {
    Ok(Classification::new(
        str_to_data_rights(&row.get::<_, String>(start)?)?,
        str_to_sensitivity(&row.get::<_, String>(start + 1)?)?,
    ))
}

impl From<rusqlite::Error> for IndexError {
    fn from(error: rusqlite::Error) -> Self {
        Self::Storage(error.to_string())
    }
}

impl From<serde_json::Error> for IndexError {
    fn from(error: serde_json::Error) -> Self {
        Self::Storage(error.to_string())
    }
}

const SCHEMA_VERSION: i64 = 1;

pub fn configure_pragmas(conn: &Connection, read_only: bool) -> Result<(), IndexError> {
    conn.busy_timeout(std::time::Duration::from_secs(5))?;
    conn.execute_batch(
        "PRAGMA foreign_keys = ON;
         PRAGMA cache_size = -16384;
         PRAGMA temp_store = MEMORY;
         PRAGMA mmap_size = 67108864;",
    )?;
    if !read_only {
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA secure_delete = ON;",
        )?;
    }
    Ok(())
}

fn schema_version(conn: &Connection) -> Result<i64, IndexError> {
    let version = conn.pragma_query_value(None, "user_version", |row| row.get(0))?;
    if version > SCHEMA_VERSION {
        return Err(IndexError::Storage("unsupported newer index schema".into()));
    }
    Ok(version)
}

pub fn init_schema(conn: &Connection) -> Result<(), IndexError> {
    let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
    let version = schema_version(&tx)?;
    let existing = tx.table_exists(None, "cases")?;
    let mut migrate = version < SCHEMA_VERSION
        || !tx.table_exists(None, "cases_fts")?
        || !tx.table_exists(None, "case_fts_map")?
        || !tx.table_exists(None, "case_error_tags")?;
    tx.execute_batch(schema::SCHEMA_SQL)?;
    for &(table, column, definition) in schema::ADDED_COLUMNS {
        if !tx.column_exists(None, table, column)? {
            tx.execute_batch(&format!(
                "ALTER TABLE {table} ADD COLUMN {column} {definition}"
            ))?;
            migrate = true;
        }
    }
    if migrate {
        tx.execute_batch("INSERT INTO cases_fts(cases_fts, rank) VALUES('secure-delete', 1)")?;
        if existing {
            tx.execute_batch(&schema::backfill_policy())?;
            tx.execute_batch(&format!(
                "DELETE FROM case_error_tags; INSERT INTO case_error_tags(tag,case_id) {}",
                schema::LEGACY_TAGS
            ))?;
            tx.execute_batch(schema::BACKFILL_FTS)?;
        }
        tx.pragma_update(
            None,
            "user_version",
            if existing { 0 } else { SCHEMA_VERSION },
        )?;
    }
    tx.commit()?;
    if existing && migrate {
        // Legacy deletes leave bytes on free pages. https://www.sqlite.org/lang_vacuum.html
        conn.execute_batch("VACUUM")?;
    }
    checkpoint_purge(conn, existing && migrate)?;
    if existing && migrate {
        conn.pragma_update(None, "user_version", SCHEMA_VERSION)?;
    }
    Ok(())
}

fn checkpoint_purge(conn: &Connection, migrated: bool) -> Result<(), IndexError> {
    let last_before_checkpoint: Option<i64> =
        conn.query_row("SELECT MAX(generation) FROM pending_purges", [], |r| {
            r.get(0)
        })?;
    if last_before_checkpoint.is_none() && !migrated {
        return Ok(());
    }
    let busy: bool = conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| r.get(0))?;
    if busy {
        return Err(IndexError::Storage(
            "restriction committed, close active readers and reopen the writable index to finish cleanup"
                .into(),
        ));
    }
    if let Some(generation) = last_before_checkpoint {
        conn.execute(
            "DELETE FROM pending_purges WHERE generation <= ?1",
            [generation],
        )?;
    }
    Ok(())
}

fn prepare_legacy_reader(conn: &Connection) -> Result<(), IndexError> {
    if !conn.table_exists(None, "cases")? {
        return Ok(());
    }
    if !conn.column_exists(None, "revisions", "original_sensitivity")?
        || !conn.column_exists(None, "revisions", "original_data_rights")?
        || !conn.column_exists(None, "revisions", "allow_export")?
    {
        conn.execute_batch(
            "CREATE TEMP VIEW revisions AS SELECT r.*, r.data_rights AS original_data_rights,
                r.sensitivity AS original_sensitivity, 1 AS allow_export FROM main.revisions r;",
        )?;
    }
    if !conn.column_exists(None, "cases", "latest_verified_revision")?
        || !conn.column_exists(None, "cases", "allow_export")?
    {
        conn.execute_batch(
            "CREATE TEMP VIEW cases AS SELECT c.*, 1 AS allow_export,
                (SELECT MAX(revision) FROM revisions WHERE case_id = c.case_id
                 AND state IN ('restored_verified','replicated_secondary','cleanup_eligible',
                    'quarantined','cleaned')) AS latest_verified_revision
             FROM main.cases c;",
        )?;
    }
    if !conn.table_exists(None, "case_error_tags")? {
        conn.execute_batch(&format!(
            "CREATE TEMP VIEW case_error_tags AS {}",
            schema::LEGACY_TAGS
        ))?;
    }
    Ok(())
}

impl SqliteIndex {
    pub fn open(db_path: &Path) -> Result<Self, IndexError> {
        Self::connect(db_path, false)
    }

    pub fn open_readonly(db_path: &Path) -> Result<Self, IndexError> {
        Self::connect(db_path, true)
    }

    fn connect(path: &Path, read_only: bool) -> Result<Self, IndexError> {
        let missing = if read_only {
            MissingDirectory::Reject
        } else {
            MissingDirectory::CreatePrivate
        };
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let directory = checked_directory(parent, missing)
            .map_err(|e| IndexError::Storage(format!("check index directory: {e}")))?;
        let name = path
            .file_name()
            .ok_or_else(|| IndexError::Storage("missing index filename".into()))?;
        let path = directory.join(name);
        match path.symlink_metadata() {
            Ok(meta) if !meta.is_file() => {
                return Err(IndexError::Storage(
                    "index must be a regular non-symlink file".into(),
                ));
            }
            #[cfg(unix)]
            Ok(meta) if std::os::unix::fs::MetadataExt::nlink(&meta) != 1 => {
                return Err(IndexError::Storage("refusing hard-linked index".into()));
            }
            Ok(_) => {}
            Err(e) if !read_only && e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(IndexError::Storage(format!("stat index: {e}"))),
        }
        let access = if read_only {
            OpenFlags::SQLITE_OPEN_READ_ONLY
        } else {
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE
        };
        let conn = Connection::open_with_flags(
            &path,
            access | OpenFlags::SQLITE_OPEN_NO_MUTEX | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        schema_version(&conn)?;
        #[cfg(unix)]
        if !read_only {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
                .map_err(|e| IndexError::Storage(format!("chmod index sqlite 0600: {e}")))?;
        }
        configure_pragmas(&conn, read_only)?;
        if read_only {
            prepare_legacy_reader(&conn)?;
        } else {
            init_schema(&conn)?;
        }
        Ok(Self {
            conn: Mutex::new(conn),
            read_only,
        })
    }

    fn write<T>(
        &self,
        operation: impl FnOnce(&Transaction<'_>) -> Result<T, IndexError>,
    ) -> Result<T, IndexError> {
        if self.read_only {
            return Err(IndexError::ReadOnly);
        }
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let result = operation(&tx)?;
        tx.commit()?;
        Ok(result)
    }

    fn lock_conn(&self) -> Result<std::sync::MutexGuard<'_, Connection>, IndexError> {
        self.conn
            .lock()
            .map_err(|_| IndexError::Storage("index mutex poisoned".to_owned()))
    }
}

#[cfg(test)]
mod tests {
    use std::{fs, time::Duration};

    use tempfile::TempDir;
    use tv_spec::{CaseId, Classification, DataRights, Sensitivity};

    use super::{Connection, IndexError, SqliteIndex};
    use crate::{IndexReader, IndexWriter};

    #[test]
    fn reopening_retries_a_committed_purge_when_an_old_snapshot_releases_the_wal()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = TempDir::new()?;
        let path = dir.path().join("index.sqlite");
        let index = SqliteIndex::open(&path)?;
        let pinned = Connection::open(&path)?;
        pinned.execute_batch(
            "INSERT INTO cases (case_id,latest_revision,data_rights,sensitivity,link_confidence,
                outcome,title,created_at,updated_at,card_json,error_tags_json,sanitized_excerpt)
             VALUES ('pinned',1,'own_open','normal','exact','success','pinnedmarker','1','1','{}','[]','');
             INSERT INTO revisions (case_id,revision,data_rights,sensitivity,link_confidence,
                state,manifest_sha256,created_at)
             VALUES ('pinned',1,'own_open','normal','exact','distilled',lower(hex(zeroblob(32))),'1');
             PRAGMA wal_checkpoint(TRUNCATE);
             BEGIN;"
        )?;
        let title: String = pinned.query_row("SELECT title FROM cases", [], |row| row.get(0))?;
        assert_eq!(title, "pinnedmarker");
        index.lock_conn()?.busy_timeout(Duration::ZERO)?;
        let id = CaseId::parse("pinned")?;
        let result = index.ratchet_classification(
            &id,
            Classification::new(DataRights::ClientNda, Sensitivity::Secret),
        );
        assert!(
            matches!(result,Err(IndexError::Storage(message)) if message.contains("committed"))
        );
        let reader = SqliteIndex::open_readonly(&path)?;
        assert_eq!(
            reader.get_case(&id)?.ok_or("missing case")?.title,
            "[vault_only]"
        );
        pinned.execute_batch("ROLLBACK")?;
        let reopened = SqliteIndex::open(&path)?;
        assert!(reopened.integrity_check()?);
        for file in [&path, &path.with_extension("sqlite-wal")] {
            if file.try_exists()? {
                let content = fs::read(file)?;
                assert!(
                    !content.windows(title.len()).any(|w| w == title.as_bytes()),
                    "stale contents in {file:?}"
                );
            }
        }
        Ok(())
    }
}
