mod fts;
mod reader;
mod writer;

use std::fs;
use std::io::ErrorKind;
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use crate::IndexError;
use crate::directory::{MissingDirectory, checked_directory};
use crate::schema;
use rusqlite::{Connection, OpenFlags, Transaction, TransactionBehavior};
use tv_spec::{ArtifactState, Classification, DataRights, LinkConfidence, Sensitivity};

pub use reader::{IndexStats, IndexedArtifactRecord, IndexedRevisionSummary};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MigrationState {
    Fresh,
    LegacyV0,
    LegacyV1,
    InterruptedMigration,
    CurrentV2,
    Unsupported(i64),
}

impl MigrationState {
    pub fn detect(conn: &Connection) -> Result<Self, IndexError> {
        let version: i64 = conn.pragma_query_value(None, "user_version", |row| row.get(0))?;
        if !(0..=SCHEMA_VERSION).contains(&version) {
            return Ok(Self::Unsupported(version));
        }
        let has_cases = conn.table_exists(None, "cases")?;
        if !has_cases {
            let has_other_schema_tables = conn.table_exists(None, "revisions")?
                || conn.table_exists(None, "artifacts")?
                || conn.table_exists(None, "cases_fts")?
                || conn.table_exists(None, "case_fts_map")?
                || conn.table_exists(None, "case_error_tags")?
                || conn.table_exists(None, "pending_purges")?;
            return Ok(if version == 0 && !has_other_schema_tables {
                Self::Fresh
            } else {
                Self::InterruptedMigration
            });
        }
        let schema_complete = conn.table_exists(None, "cases_fts")?
            && conn.table_exists(None, "case_fts_map")?
            && conn.table_exists(None, "case_error_tags")?
            && conn.table_exists(None, "pending_purges")?
            && schema::ADDED_COLUMNS
                .iter()
                .try_fold(true, |ok, &(table, column, _)| {
                    Ok::<bool, rusqlite::Error>(ok && conn.column_exists(None, table, column)?)
                })?;
        match version {
            v if v == SCHEMA_VERSION => Ok(if schema_complete {
                Self::CurrentV2
            } else {
                Self::InterruptedMigration
            }),
            1 => Ok(Self::LegacyV1),
            0 => Ok(if schema_complete {
                Self::InterruptedMigration
            } else {
                Self::LegacyV0
            }),
            other => Ok(Self::Unsupported(other)),
        }
    }
}

/// Read-only handle to the SQLite index. Cannot mutate the database at compile time.
pub struct ReadOnlySqliteIndex {
    conn: Mutex<Connection>,
}

impl std::fmt::Debug for ReadOnlySqliteIndex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReadOnlySqliteIndex")
            .finish_non_exhaustive()
    }
}

impl ReadOnlySqliteIndex {
    pub(super) fn lock_conn(&self) -> Result<std::sync::MutexGuard<'_, Connection>, IndexError> {
        self.conn
            .lock()
            .map_err(|_| IndexError::Storage("index mutex poisoned".to_owned()))
    }
}

/// Writable handle to the SQLite index.
pub struct SqliteIndex {
    inner: ReadOnlySqliteIndex,
}

impl std::fmt::Debug for SqliteIndex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SqliteIndex").finish_non_exhaustive()
    }
}

impl Deref for SqliteIndex {
    type Target = ReadOnlySqliteIndex;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl AsRef<ReadOnlySqliteIndex> for ReadOnlySqliteIndex {
    fn as_ref(&self) -> &ReadOnlySqliteIndex {
        self
    }
}

impl AsRef<ReadOnlySqliteIndex> for SqliteIndex {
    fn as_ref(&self) -> &ReadOnlySqliteIndex {
        &self.inner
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

const SCHEMA_VERSION: i64 = 2;

static BACKUP_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempBackupGuard(PathBuf);

impl TempBackupGuard {
    fn remove_now(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

impl Drop for TempBackupGuard {
    fn drop(&mut self) {
        self.remove_now();
    }
}

#[cfg(unix)]
fn check_existing_backup(path: &Path) -> Result<bool, IndexError> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let delays_ms = [10_u64, 10, 10];
    for attempt in 0..=delays_ms.len() {
        match path.symlink_metadata() {
            Ok(meta) => {
                if !meta.is_file() {
                    return Err(IndexError::Storage(
                        "pre-migration backup path must be a regular non-symlink file".into(),
                    ));
                }
                if meta.permissions().mode() & 0o077 != 0 {
                    return Err(IndexError::Storage(
                        "pre-migration backup must be a private, single-link file (0600)".into(),
                    ));
                }
                if meta.nlink() != 1 {
                    if let Some(&ms) = delays_ms.get(attempt) {
                        std::thread::sleep(Duration::from_millis(ms));
                        continue;
                    }
                    return Err(IndexError::Storage(
                        "pre-migration backup must be a private, single-link file (0600)".into(),
                    ));
                }
                return Ok(true);
            }
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(false),
            Err(e) => {
                return Err(IndexError::Storage(format!(
                    "stat pre-migration backup: {e}"
                )));
            }
        }
    }
    Ok(false)
}

#[cfg(not(unix))]
fn check_existing_backup(path: &Path) -> Result<bool, IndexError> {
    match path.symlink_metadata() {
        Ok(meta) => {
            if !meta.is_file() {
                return Err(IndexError::Storage(
                    "pre-migration backup path must be a regular non-symlink file".into(),
                ));
            }
            Ok(true)
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(e) => Err(IndexError::Storage(format!(
            "stat pre-migration backup: {e}"
        ))),
    }
}

fn run_bounded_backup(conn: &Connection, dst: &mut Connection) -> Result<(), IndexError> {
    let backup = rusqlite::backup::Backup::new(conn, dst)?;
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match backup.step(256) {
            Ok(rusqlite::backup::StepResult::Done) => return Ok(()),
            Ok(rusqlite::backup::StepResult::More) => {}
            Ok(rusqlite::backup::StepResult::Busy | rusqlite::backup::StepResult::Locked) => {
                if Instant::now() >= deadline {
                    return Err(IndexError::Storage(
                        "pre-migration backup timed out waiting for database lock".into(),
                    ));
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Ok(_) => {
                return Err(IndexError::Storage(
                    "unexpected SQLite backup step result".into(),
                ));
            }
            Err(err) => return Err(err.into()),
        }
    }
}

fn backup_before_migration(
    conn: &Connection,
    db_path: &Path,
    from_version: i64,
) -> Result<(), IndexError> {
    let parent = db_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let name = db_path
        .file_name()
        .ok_or_else(|| IndexError::Storage("missing index filename".into()))?
        .to_string_lossy();
    let bak_path = parent.join(format!("{name}.v{from_version}.bak"));
    if check_existing_backup(&bak_path)? {
        return Ok(());
    }

    let pid = std::process::id();
    let mut created = None;
    for _ in 0..32 {
        let seq = BACKUP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let candidate = parent.join(format!("{name}.v{from_version}.bak.{pid}.{seq}.tmp"));
        let mut opts = fs::OpenOptions::new();
        opts.read(true).write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&candidate) {
            Ok(file) => {
                created = Some((file, TempBackupGuard(candidate)));
                break;
            }
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
            Err(e) => {
                return Err(IndexError::Storage(format!(
                    "create pre-migration backup temp file: {e}"
                )));
            }
        }
    }
    let (tmp_file, mut guard) = created.ok_or_else(|| {
        IndexError::Storage("exhausted temporary filenames for pre-migration backup".into())
    })?;

    let mut dst = Connection::open_with_flags(
        &guard.0,
        OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    dst.execute_batch("PRAGMA journal_mode = DELETE; PRAGMA synchronous = FULL;")?;
    run_bounded_backup(conn, &mut dst)?;
    dst.close().map_err(|(_, err)| IndexError::from(err))?;
    tmp_file.sync_all()?;
    drop(tmp_file);

    let publish = fs::hard_link(&guard.0, &bak_path);
    guard.remove_now();
    match publish {
        Ok(()) => {}
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {
            if !check_existing_backup(&bak_path)? {
                return Err(IndexError::Storage(
                    "pre-migration backup target vanished".into(),
                ));
            }
        }
        Err(e) => {
            return Err(IndexError::Storage(format!(
                "publish pre-migration backup: {e}"
            )));
        }
    }
    #[cfg(unix)]
    if let Ok(dir) = fs::File::open(parent) {
        let _ = dir.sync_all();
    }
    Ok(())
}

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

fn require_supported_state(conn: &Connection) -> Result<MigrationState, IndexError> {
    let state = MigrationState::detect(conn)?;
    if matches!(state, MigrationState::Unsupported(_)) {
        return Err(IndexError::Storage("unsupported newer index schema".into()));
    }
    Ok(state)
}

pub fn init_schema(conn: &Connection) -> Result<(), IndexError> {
    let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
    let state = require_supported_state(&tx)?;
    if state == MigrationState::CurrentV2 {
        drop(tx);
        checkpoint_purge(conn, false)?;
        return Ok(());
    }
    let existing = state != MigrationState::Fresh;
    tx.execute_batch(schema::SCHEMA_SQL)?;
    for &(table, column, definition) in schema::ADDED_COLUMNS {
        if !tx.column_exists(None, table, column)? {
            tx.execute_batch(&format!(
                "ALTER TABLE {table} ADD COLUMN {column} {definition}"
            ))?;
        }
    }
    tx.execute_batch(schema::POST_MIGRATE_INDEXES_SQL)?;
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
    tx.commit()?;
    if existing {
        // Legacy deletes leave bytes on free pages. https://www.sqlite.org/lang_vacuum.html
        conn.execute_batch("VACUUM")?;
    }
    checkpoint_purge(conn, existing)?;
    if existing {
        conn.pragma_update(None, "user_version", SCHEMA_VERSION)?;
    }
    Ok(())
}

struct BusyTimeoutGuard<'a> {
    conn: &'a Connection,
    restore_ms: Option<u64>,
}

impl<'a> BusyTimeoutGuard<'a> {
    fn cap(conn: &'a Connection, max_ms: u64) -> Result<Self, IndexError> {
        let current: i64 = conn.pragma_query_value(None, "busy_timeout", |r| r.get(0))?;
        let current_u64 = u64::try_from(current).unwrap_or(0);
        if current_u64 > max_ms {
            conn.busy_timeout(Duration::from_millis(max_ms))?;
            Ok(Self {
                conn,
                restore_ms: Some(current_u64),
            })
        } else {
            Ok(Self {
                conn,
                restore_ms: None,
            })
        }
    }
}

impl Drop for BusyTimeoutGuard<'_> {
    fn drop(&mut self) {
        if let Some(ms) = self.restore_ms {
            let _ = self.conn.busy_timeout(Duration::from_millis(ms));
        }
    }
}

fn checkpoint_purge(conn: &Connection, migrated: bool) -> Result<(), IndexError> {
    let last_before_checkpoint: Option<i64> =
        conn.query_row("SELECT MAX(generation) FROM pending_purges", [], |r| {
            r.get(0)
        })?;
    if last_before_checkpoint.is_none() && !migrated {
        return Ok(());
    }
    let _timeout_guard = BusyTimeoutGuard::cap(conn, 50)?;
    let delays_ms = [25_u64, 50, 100];
    for attempt in 0..=delays_ms.len() {
        match conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
            r.get::<_, bool>(0)
        }) {
            Ok(false) => {
                if let Some(generation) = last_before_checkpoint {
                    conn.execute(
                        "DELETE FROM pending_purges WHERE generation <= ?1",
                        [generation],
                    )?;
                }
                return Ok(());
            }
            Ok(true) => {}
            Err(rusqlite::Error::SqliteFailure(err, _))
                if matches!(
                    err.code,
                    rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked
                ) => {}
            Err(err) => return Err(err.into()),
        }
        if let Some(&ms) = delays_ms.get(attempt) {
            std::thread::sleep(Duration::from_millis(ms));
        }
    }
    Err(IndexError::Storage(
        "restriction committed, close active readers and reopen the writable index to finish cleanup"
            .into(),
    ))
}

fn prepare_legacy_reader(conn: &Connection) -> Result<(), IndexError> {
    if !conn.table_exists(None, "cases")? {
        return Ok(());
    }
    if !conn.column_exists(None, "revisions", "original_sensitivity")?
        || !conn.column_exists(None, "revisions", "original_data_rights")?
        || !conn.column_exists(None, "revisions", "allow_export")?
    {
        let mut extra = Vec::new();
        if !conn.column_exists(None, "revisions", "original_data_rights")? {
            extra.push("r.data_rights AS original_data_rights");
        }
        if !conn.column_exists(None, "revisions", "original_sensitivity")? {
            extra.push("r.sensitivity AS original_sensitivity");
        }
        if !conn.column_exists(None, "revisions", "allow_export")? {
            extra.push("1 AS allow_export");
        }
        if !extra.is_empty() {
            conn.execute_batch(&format!(
                "CREATE TEMP VIEW revisions AS SELECT r.*, {} FROM main.revisions r;",
                extra.join(", ")
            ))?;
        }
    }
    let mut case_extra = Vec::new();
    if !conn.column_exists(None, "cases", "allow_export")? {
        case_extra.push("1 AS allow_export");
    }
    if !conn.column_exists(None, "cases", "latest_verified_revision")? {
        case_extra.push(
            "(SELECT MAX(revision) FROM revisions WHERE case_id = c.case_id \
              AND state IN ('restored_verified','replicated_secondary','cleanup_eligible',\
                 'quarantined','cleaned')) AS latest_verified_revision",
        );
    }
    if !conn.column_exists(None, "cases", "benchmark_candidate")? {
        case_extra.push("0 AS benchmark_candidate");
    }
    if !conn.column_exists(None, "cases", "parent_session_id")? {
        case_extra.push("NULL AS parent_session_id");
    }
    if !case_extra.is_empty() {
        conn.execute_batch(&format!(
            "CREATE TEMP VIEW cases AS SELECT c.*, {} FROM main.cases c;",
            case_extra.join(", ")
        ))?;
    }
    if !conn.table_exists(None, "case_error_tags")? {
        conn.execute_batch(&format!(
            "CREATE TEMP VIEW case_error_tags AS {}",
            schema::LEGACY_TAGS
        ))?;
    }
    Ok(())
}

fn open_connection(path: &Path, read_only: bool) -> Result<(PathBuf, Connection), IndexError> {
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
    require_supported_state(&conn)?;
    #[cfg(unix)]
    if !read_only {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
            .map_err(|e| IndexError::Storage(format!("chmod index sqlite 0600: {e}")))?;
    }
    configure_pragmas(&conn, read_only)?;
    Ok((path, conn))
}

impl ReadOnlySqliteIndex {
    pub fn open(db_path: &Path) -> Result<Self, IndexError> {
        let (_path, conn) = open_connection(db_path, true)?;
        let version: i64 = conn.pragma_query_value(None, "user_version", |row| row.get(0))?;
        if MigrationState::detect(&conn)? == MigrationState::InterruptedMigration && version > 0 {
            return Err(IndexError::Storage(
                "index schema is incomplete or interrupted; open writable to recover".into(),
            ));
        }
        prepare_legacy_reader(&conn)?;
        conn.execute_batch("PRAGMA query_only = ON;")?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }
}

impl SqliteIndex {
    pub fn open(db_path: &Path) -> Result<Self, IndexError> {
        let (path, conn) = open_connection(db_path, false)?;
        if MigrationState::detect(&conn)? == MigrationState::LegacyV1 {
            backup_before_migration(&conn, &path, 1)?;
        }
        init_schema(&conn)?;
        Ok(Self {
            inner: ReadOnlySqliteIndex {
                conn: Mutex::new(conn),
            },
        })
    }

    pub fn open_readonly(db_path: &Path) -> Result<ReadOnlySqliteIndex, IndexError> {
        ReadOnlySqliteIndex::open(db_path)
    }

    #[must_use]
    pub fn into_readonly(self) -> ReadOnlySqliteIndex {
        self.inner
    }

    fn write<T>(
        &self,
        operation: impl FnOnce(&Transaction<'_>) -> Result<T, IndexError>,
    ) -> Result<T, IndexError> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let result = operation(&tx)?;
        tx.commit()?;
        Ok(result)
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
