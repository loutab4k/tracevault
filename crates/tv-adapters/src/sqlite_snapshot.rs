use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

use rusqlite::backup::Backup;
use rusqlite::{Connection, OpenFlags};
use tempfile::TempDir;

use crate::AdapterError;

pub const DEFAULT_BACKUP_MAX_BYTES: u64 = 512 * 1024 * 1024;
const BUSY_TIMEOUT: Duration = Duration::from_secs(5);
const BACKUP_STEP_PAGES: i32 = 256;
const BACKUP_STEP_PAUSE: Duration = Duration::from_millis(5);
const IDLE_COPY_ATTEMPTS: usize = 3;

impl From<rusqlite::Error> for AdapterError {
    fn from(error: rusqlite::Error) -> Self {
        Self::SourceIo(error.to_string())
    }
}

pub(crate) struct TableColumns(BTreeSet<String>);

impl TableColumns {
    pub(crate) fn inspect(conn: &Connection, table: &'static str) -> Result<Self, AdapterError> {
        let mut stmt = conn.prepare("SELECT lower(name) FROM pragma_table_info(?1)")?;
        let columns = stmt
            .query_map([table], |row| row.get::<_, String>(0))?
            .collect::<Result<_, _>>()?;
        Ok(Self(columns))
    }

    pub(crate) fn has(&self, name: &str) -> bool {
        self.0.contains(name)
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(crate) fn optional(&self, column: &'static str) -> &'static str {
        let name = column.rsplit_once('.').map_or(column, |(_, name)| name);
        if self.has(name) { column } else { "NULL" }
    }

    pub(crate) fn projection(&self, names: &[&'static str]) -> String {
        names
            .iter()
            .map(|name| self.optional(name))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FileStamp {
    size: u64,
    mtime_nanos: u128,
    inode: u64,
}

fn file_stamp(path: &Path) -> Option<FileStamp> {
    let meta = fs::metadata(path).ok()?;
    let mtime_nanos = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_nanos());
    #[cfg(unix)]
    let inode = {
        use std::os::unix::fs::MetadataExt;
        meta.ino()
    };
    #[cfg(not(unix))]
    let inode = 0u64;
    Some(FileStamp {
        size: meta.len(),
        mtime_nanos,
        inode,
    })
}

fn sidecar_path(db_path: &Path, suffix: &str) -> PathBuf {
    let mut os = db_path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

fn encode_sqlite_uri_path(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '%' => out.push_str("%25"),
            '?' => out.push_str("%3F"),
            '#' => out.push_str("%23"),
            other => out.push(other),
        }
    }
    out
}

fn try_consistent_idle_copy(resolved: &Path, snap_path: &Path) -> bool {
    let wal_path = sidecar_path(resolved, "-wal");
    let shm_path = sidecar_path(resolved, "-shm");
    let journal_path = sidecar_path(resolved, "-journal");
    if shm_path.exists() || journal_path.exists() {
        return false;
    }

    let before_db = file_stamp(resolved);
    let before_wal = file_stamp(&wal_path);
    if before_db.is_none() {
        return false;
    }

    let snap_wal = sidecar_path(snap_path, "-wal");
    let copied = fs::copy(resolved, snap_path).is_ok()
        && (before_wal.is_none() || fs::copy(&wal_path, &snap_wal).is_ok());

    if !copied {
        let _ = fs::remove_file(snap_path);
        let _ = fs::remove_file(&snap_wal);
        return false;
    }

    let after_db = file_stamp(resolved);
    let after_wal = file_stamp(&wal_path);
    if before_db == after_db
        && before_wal == after_wal
        && !shm_path.exists()
        && !journal_path.exists()
    {
        return true;
    }

    let _ = fs::remove_file(snap_path);
    let _ = fs::remove_file(&snap_wal);
    false
}

fn backup_via_online_api(resolved: &Path, snap_path: &Path) -> Result<(), AdapterError> {
    let src = Connection::open_with_flags(
        resolved,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| AdapterError::SourceIo(format!("open readonly source failed: {e}")))?;
    src.busy_timeout(BUSY_TIMEOUT)
        .map_err(|e| AdapterError::SourceIo(format!("set busy_timeout failed: {e}")))?;
    src.pragma_update(None, "query_only", "ON")
        .map_err(|e| AdapterError::SourceIo(format!("set query_only failed: {e}")))?;

    let mut dst = Connection::open_with_flags(
        snap_path,
        OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| AdapterError::SourceIo(format!("create snapshot db failed: {e}")))?;

    let backup = Backup::new(&src, &mut dst)
        .map_err(|e| AdapterError::SourceIo(format!("init sqlite backup failed: {e}")))?;
    backup
        .run_to_completion(BACKUP_STEP_PAGES, BACKUP_STEP_PAUSE, None)
        .map_err(|e| AdapterError::SourceIo(format!("sqlite online backup failed: {e}")))?;
    Ok(())
}

fn read_large_db<T, F>(resolved: &Path, reader: F) -> Result<T, AdapterError>
where
    F: FnOnce(&Connection) -> Result<T, AdapterError>,
{
    let wal_exists = sidecar_path(resolved, "-wal").exists();
    let shm_exists = sidecar_path(resolved, "-shm").exists();
    let journal_exists = sidecar_path(resolved, "-journal").exists();

    if shm_exists && !journal_exists {
        let conn = Connection::open_with_flags(
            resolved,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|e| AdapterError::SourceIo(format!("open live wal db readonly failed: {e}")))?;
        conn.busy_timeout(BUSY_TIMEOUT)
            .map_err(|e| AdapterError::SourceIo(format!("set busy_timeout failed: {e}")))?;
        conn.pragma_update(None, "query_only", "ON")
            .map_err(|e| AdapterError::SourceIo(format!("set query_only failed: {e}")))?;
        conn.execute_batch("BEGIN DEFERRED").map_err(|e| {
            AdapterError::SourceIo(format!("begin readonly snapshot tx failed: {e}"))
        })?;
        let res = reader(&conn);
        let _ = conn.execute_batch("ROLLBACK");
        return res;
    }

    if wal_exists || shm_exists || journal_exists {
        return Err(AdapterError::SourceIo(
            "refusing immutable read on large sqlite db with active sidecar without live -shm"
                .to_owned(),
        ));
    }

    let before = file_stamp(resolved);
    let uri = format!("file:{}?immutable=1", encode_sqlite_uri_path(resolved));
    let conn = Connection::open_with_flags(
        uri,
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_URI
            | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| AdapterError::SourceIo(format!("open large immutable db failed: {e}")))?;
    let result = reader(&conn)?;
    drop(conn);

    let after = file_stamp(resolved);
    let sidecars_appeared = sidecar_path(resolved, "-wal").exists()
        || sidecar_path(resolved, "-shm").exists()
        || sidecar_path(resolved, "-journal").exists();
    if before.is_none() || before != after || sidecars_appeared {
        return Err(AdapterError::SourceIo(
            "large sqlite db changed during immutable read; aborting torn snapshot".to_owned(),
        ));
    }
    Ok(result)
}

#[cfg(unix)]
fn restrict_dir_mode(path: &Path) -> Result<(), AdapterError> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
        .map_err(|e| AdapterError::SourceIo(format!("chmod temp dir failed: {e}")))
}

#[cfg(not(unix))]
fn restrict_dir_mode(_path: &Path) -> Result<(), AdapterError> {
    Ok(())
}

pub fn with_readonly_sqlite_snapshot<T, F>(
    db_path: &Path,
    backup_max_bytes: u64,
    reader: F,
) -> Result<T, AdapterError>
where
    F: FnOnce(&Connection) -> Result<T, AdapterError>,
{
    let resolved = fs::canonicalize(db_path)
        .map_err(|e| AdapterError::SourceIo(format!("sqlite path unreadable: {e}")))?;
    let meta = fs::metadata(&resolved)
        .map_err(|e| AdapterError::SourceIo(format!("sqlite stat failed: {e}")))?;
    let wal_len = fs::metadata(sidecar_path(&resolved, "-wal")).map_or(0, |m| m.len());
    let total_bytes = meta.len().saturating_add(wal_len);
    if total_bytes > backup_max_bytes {
        return read_large_db(&resolved, reader);
    }

    let tmp = TempDir::new()
        .map_err(|e| AdapterError::SourceIo(format!("create temp snapshot dir failed: {e}")))?;
    restrict_dir_mode(tmp.path())?;
    let snap_path = tmp.path().join("snapshot.sqlite");

    let mut copied = false;
    for _ in 0..IDLE_COPY_ATTEMPTS {
        if try_consistent_idle_copy(&resolved, &snap_path) {
            copied = true;
            break;
        }
        if sidecar_path(&resolved, "-shm").exists() || sidecar_path(&resolved, "-journal").exists()
        {
            break;
        }
    }

    if !copied {
        if !sidecar_path(&resolved, "-shm").exists()
            && !sidecar_path(&resolved, "-journal").exists()
        {
            return Err(AdapterError::SourceIo(
                "idle sqlite db changed repeatedly during copy; refusing direct open".to_owned(),
            ));
        }
        backup_via_online_api(&resolved, &snap_path)?;
    }

    let conn = Connection::open_with_flags(
        &snap_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| AdapterError::SourceIo(format!("open snapshot readonly failed: {e}")))?;
    reader(&conn)
}
