use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

use rusqlite::backup::Backup;
use rusqlite::{Connection, OpenFlags};
use tempfile::TempDir;
use tv_spec::{
    has_relative_prefix_or_root, is_allowed_local_disk_path, is_windows_drive_abs,
    strip_verbatim_disk,
};

use crate::AdapterError;

pub const DEFAULT_BACKUP_MAX_BYTES: u64 = 512 * 1024 * 1024;
#[cfg(windows)]
const WINDOWS_LOCK_BYTE_CAP: u64 = 0x4000_0000 - 65_536;
const BUSY_TIMEOUT: Duration = Duration::from_secs(5);
const BACKUP_STEP_PAGES: i32 = 256;
const BACKUP_STEP_PAUSE: Duration = Duration::from_millis(5);
const IDLE_COPY_ATTEMPTS: usize = 3;
// SQLite's wal-index header version (wal.c: WALINDEX_MAX_VERSION = 3007000).
const SQLITE_WAL_INDEX_VERSION: u32 = 3_007_000;
const SQLITE_SHM_MIN_BYTES: u64 = 32;
const SQLITE_HEADER_BYTES: usize = 100;

impl From<rusqlite::Error> for AdapterError {
    fn from(error: rusqlite::Error) -> Self {
        sqlite_error("SQLite source query failed", &error)
    }
}

// SQLite's full message can contain database-controlled text, including schema identifiers.
fn sqlite_error(operation: &'static str, error: &rusqlite::Error) -> AdapterError {
    let message = match error {
        rusqlite::Error::SqliteFailure(code, _)
        | rusqlite::Error::SqlInputError { error: code, .. } => {
            format!("{operation}: {code}")
        }
        _ => operation.to_owned(),
    };
    AdapterError::SourceIo(message)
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
    header: [u8; SQLITE_HEADER_BYTES],
}

fn open_regular_file(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.custom_flags(0x0020_0000);
    }
    let file = opts.open(path)?;
    let meta = file.metadata()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(io::Error::other("refusing invalid SQLite source file"));
    }
    Ok(file)
}

fn inspect_regular_file(path: &Path) -> Result<Option<fs::Metadata>, AdapterError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if !meta.file_type().is_symlink() && meta.is_file() => Ok(Some(meta)),
        Ok(_) => Err(AdapterError::SourceIo(
            "refusing symlink or non-regular SQLite file".into(),
        )),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(AdapterError::SourceIo(format!("sqlite stat failed: {e}"))),
    }
}

fn validate_sqlite_files(resolved: &Path) -> Result<fs::Metadata, AdapterError> {
    let meta = inspect_regular_file(resolved)?
        .ok_or_else(|| AdapterError::SourceIo("expected a regular SQLite database file".into()))?;
    for suffix in ["-wal", "-shm", "-journal"] {
        let _ = inspect_regular_file(&sidecar_path(resolved, suffix))?;
    }
    Ok(meta)
}

fn file_stamp(path: &Path) -> Result<Option<FileStamp>, AdapterError> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(AdapterError::SourceIo(format!("sqlite stat failed: {e}"))),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(AdapterError::SourceIo(
            "refusing symlink or non-regular SQLite file".into(),
        ));
    }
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
    let mut header = [0_u8; SQLITE_HEADER_BYTES];
    if meta.len() >= SQLITE_HEADER_BYTES as u64 {
        let mut file = open_regular_file(path)
            .map_err(|e| AdapterError::SourceIo(format!("open sqlite header failed: {e}")))?;
        file.read_exact(&mut header)
            .map_err(|e| AdapterError::SourceIo(format!("read sqlite header failed: {e}")))?;
    }
    Ok(Some(FileStamp {
        size: meta.len(),
        mtime_nanos,
        inode,
        header,
    }))
}

fn sidecar_path(db_path: &Path, suffix: &str) -> PathBuf {
    let mut os = db_path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

/// Format a local-disk SQLite path as an immutable `file:` URI (`file:///...`).
pub(crate) fn sqlite_immutable_uri(path: &Path) -> Result<String, AdapterError> {
    let raw = path
        .to_str()
        .ok_or_else(|| AdapterError::SourceIo("SQLite database path must be valid UTF-8".into()))?;
    let stripped = if let Some(after) = raw.strip_prefix(r"\\?\") {
        let bytes = after.as_bytes();
        if bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && bytes[2] == b'\\'
        {
            after
        } else {
            return Err(AdapterError::SourceIo(
                "refusing non-disk verbatim SQLite path".into(),
            ));
        }
    } else {
        raw
    };
    let forward = stripped.replace('\\', "/");
    if forward.starts_with("//") {
        return Err(AdapterError::SourceIo(
            "refusing UNC or network SQLite path".into(),
        ));
    }
    let uri_path = if is_windows_drive_abs(&forward) {
        format!("/{forward}")
    } else if forward.starts_with('/') {
        forward
    } else {
        return Err(AdapterError::SourceIo(
            "SQLite immutable URI requires an absolute local path".into(),
        ));
    };
    let mut out = String::with_capacity(uri_path.len() + 24);
    out.push_str("file://");
    for ch in uri_path.chars() {
        match ch {
            '%' => out.push_str("%25"),
            '?' => out.push_str("%3F"),
            '#' => out.push_str("%23"),
            other => out.push(other),
        }
    }
    out.push_str("?immutable=1");
    Ok(out)
}

fn sidecar_meta(db: &Path, suffix: &str) -> Option<fs::Metadata> {
    let meta = fs::symlink_metadata(sidecar_path(db, suffix)).ok()?;
    (!meta.file_type().is_symlink() && meta.is_file()).then_some(meta)
}

fn sidecar_exists(db: &Path, suffix: &str) -> bool {
    fs::symlink_metadata(sidecar_path(db, suffix)).is_ok()
}

fn nonempty_sidecar(db: &Path, suffix: &str) -> bool {
    sidecar_meta(db, suffix).is_some_and(|meta| meta.len() > 0)
}

fn initialized_shm(db: &Path) -> bool {
    let path = sidecar_path(db, "-shm");
    let Some(meta) = sidecar_meta(db, "-shm") else {
        return false;
    };
    if meta.len() < SQLITE_SHM_MIN_BYTES {
        return false;
    }
    let mut header = [0; 4];
    open_regular_file(&path)
        .and_then(|mut file| file.read_exact(&mut header))
        .is_ok()
        && header == SQLITE_WAL_INDEX_VERSION.to_ne_bytes()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SqliteSourceMode {
    IdleClean,
    IdleEmptyOrStaleWal,
    LiveWal,
    LiveRollbackJournal,
    Inconsistent,
}

fn has_rollback_journal_header(db: &Path) -> bool {
    // A leftover journal beside a WAL database can cause a read-only open to create -shm.
    // SQLite file format bytes 18 and 19 are both 1 only in rollback mode.
    let mut header = [0; 20];
    open_regular_file(db)
        .and_then(|mut file| file.read_exact(&mut header))
        .is_ok()
        && header[18..] == [1, 1]
}

fn classify_source_mode(db: &Path) -> SqliteSourceMode {
    let wal_exists = sidecar_exists(db, "-wal");
    let shm_exists = sidecar_exists(db, "-shm");
    let journal_exists = sidecar_exists(db, "-journal");

    if !wal_exists && !shm_exists && !journal_exists {
        return SqliteSourceMode::IdleClean;
    }

    if nonempty_sidecar(db, "-journal") {
        return if has_rollback_journal_header(db) {
            SqliteSourceMode::LiveRollbackJournal
        } else {
            SqliteSourceMode::Inconsistent
        };
    }

    let wal_nonempty = nonempty_sidecar(db, "-wal");
    let shm_initialized = initialized_shm(db);

    // An empty -wal with an initialized -shm and no -journal is a valid live WAL.
    // An empty -journal beside an idle/empty WAL must stay in IdleEmptyOrStaleWal
    // so we never open the live DB directly.
    if shm_initialized && wal_exists && (!journal_exists || wal_nonempty) {
        return SqliteSourceMode::LiveWal;
    }

    if shm_exists && wal_nonempty {
        return SqliteSourceMode::Inconsistent;
    }

    SqliteSourceMode::IdleEmptyOrStaleWal
}

fn is_idle_copy_safe(mode: SqliteSourceMode) -> bool {
    matches!(
        mode,
        SqliteSourceMode::IdleClean | SqliteSourceMode::IdleEmptyOrStaleWal
    )
}

struct TempSnapshotGuard<'a> {
    snap_path: &'a Path,
    snap_wal: PathBuf,
    keep: bool,
}

impl<'a> TempSnapshotGuard<'a> {
    fn new(snap_path: &'a Path) -> Self {
        Self {
            snap_path,
            snap_wal: sidecar_path(snap_path, "-wal"),
            keep: false,
        }
    }

    fn keep(mut self) {
        self.keep = true;
    }
}

impl Drop for TempSnapshotGuard<'_> {
    fn drop(&mut self) {
        if !self.keep {
            let _ = fs::remove_file(self.snap_path);
            let _ = fs::remove_file(&self.snap_wal);
        }
    }
}

fn copy_regular_bounded(src: &Path, dst: &Path, max_bytes: u64) -> io::Result<()> {
    let before = fs::symlink_metadata(src)?;
    if before.file_type().is_symlink() || !before.is_file() || before.len() > max_bytes {
        return Err(io::Error::other("refusing invalid SQLite source file"));
    }
    let file = open_regular_file(src)?;
    let opened = file.metadata()?;
    if !opened.is_file() || opened.len() > max_bytes {
        return Err(io::Error::other("refusing invalid SQLite source file"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (before.dev(), before.ino()) != (opened.dev(), opened.ino()) {
            return Err(io::Error::other("SQLite source changed during open"));
        }
    }
    let mut out = File::create(dst)?;
    let copied = io::copy(&mut file.take(max_bytes + 1), &mut out)?;
    if copied > max_bytes {
        return Err(io::Error::other("SQLite source exceeded copy limit"));
    }
    Ok(())
}

fn try_consistent_idle_copy(resolved: &Path, snap_path: &Path, max_bytes: u64) -> bool {
    if validate_sqlite_files(resolved).is_err()
        || !is_idle_copy_safe(classify_source_mode(resolved))
    {
        return false;
    }

    let wal_path = sidecar_path(resolved, "-wal");
    let Ok(Some(before_db)) = file_stamp(resolved) else {
        return false;
    };
    let Ok(before_wal) = file_stamp(&wal_path) else {
        return false;
    };

    let guard = TempSnapshotGuard::new(snap_path);
    let copied = copy_regular_bounded(resolved, guard.snap_path, max_bytes).is_ok()
        && (before_wal.is_none()
            || copy_regular_bounded(&wal_path, &guard.snap_wal, max_bytes).is_ok());

    if !copied {
        return false;
    }

    let Ok(Some(after_db)) = file_stamp(resolved) else {
        return false;
    };
    let Ok(after_wal) = file_stamp(&wal_path) else {
        return false;
    };
    if validate_sqlite_files(resolved).is_ok()
        && before_db == after_db
        && before_wal == after_wal
        && is_idle_copy_safe(classify_source_mode(resolved))
    {
        guard.keep();
        return true;
    }

    false
}

fn backup_via_online_api(resolved: &Path, snap_path: &Path) -> Result<(), AdapterError> {
    let src = Connection::open_with_flags(
        resolved,
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .map_err(|e| sqlite_error("open readonly source failed", &e))?;
    src.busy_timeout(BUSY_TIMEOUT)
        .map_err(|e| sqlite_error("set busy_timeout failed", &e))?;
    src.pragma_update(None, "query_only", "ON")
        .map_err(|e| sqlite_error("set query_only failed", &e))?;

    let mut dst = Connection::open_with_flags(
        snap_path,
        OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| sqlite_error("create snapshot db failed", &e))?;

    let backup =
        Backup::new(&src, &mut dst).map_err(|e| sqlite_error("init sqlite backup failed", &e))?;
    backup
        .run_to_completion(BACKUP_STEP_PAGES, BACKUP_STEP_PAUSE, None)
        .map_err(|e| sqlite_error("sqlite online backup failed", &e))?;
    Ok(())
}

fn read_large_db<T, F>(resolved: &Path, reader: F) -> Result<T, AdapterError>
where
    F: FnOnce(&Connection) -> Result<T, AdapterError>,
{
    let _ = validate_sqlite_files(resolved)?;
    match classify_source_mode(resolved) {
        SqliteSourceMode::LiveWal => {
            let conn = Connection::open_with_flags(
                resolved,
                OpenFlags::SQLITE_OPEN_READ_ONLY
                    | OpenFlags::SQLITE_OPEN_NO_MUTEX
                    | OpenFlags::SQLITE_OPEN_NOFOLLOW,
            )
            .map_err(|e| sqlite_error("open live wal db readonly failed", &e))?;
            conn.busy_timeout(BUSY_TIMEOUT)
                .map_err(|e| sqlite_error("set busy_timeout failed", &e))?;
            conn.pragma_update(None, "query_only", "ON")
                .map_err(|e| sqlite_error("set query_only failed", &e))?;
            conn.execute_batch("BEGIN DEFERRED")
                .map_err(|e| sqlite_error("begin readonly snapshot tx failed", &e))?;
            let res = reader(&conn);
            let _ = conn.execute_batch("ROLLBACK");
            res
        }
        SqliteSourceMode::IdleClean => {
            let before = file_stamp(resolved)?;
            let uri = sqlite_immutable_uri(resolved)?;
            let conn = Connection::open_with_flags(
                uri,
                OpenFlags::SQLITE_OPEN_READ_ONLY
                    | OpenFlags::SQLITE_OPEN_URI
                    | OpenFlags::SQLITE_OPEN_NO_MUTEX
                    | OpenFlags::SQLITE_OPEN_NOFOLLOW,
            )
            .map_err(|e| sqlite_error("open large immutable db failed", &e))?;
            let result = reader(&conn)?;
            drop(conn);

            let after = file_stamp(resolved)?;
            if before.is_none()
                || before != after
                || classify_source_mode(resolved) != SqliteSourceMode::IdleClean
            {
                return Err(AdapterError::SourceIo(
                    "large sqlite db changed during immutable read; aborting torn snapshot"
                        .to_owned(),
                ));
            }
            Ok(result)
        }
        SqliteSourceMode::IdleEmptyOrStaleWal | SqliteSourceMode::LiveRollbackJournal => {
            Err(AdapterError::SourceIo(
                "refusing immutable read on large sqlite db with active sidecar without live -shm"
                    .to_owned(),
            ))
        }
        SqliteSourceMode::Inconsistent => Err(AdapterError::SourceIo(
            "cannot safely open large SQLite source with inconsistent sidecars".to_owned(),
        )),
    }
}

#[cfg(unix)]
fn restrict_dir_mode(path: &Path) -> Result<(), AdapterError> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
        .map_err(|e| AdapterError::SourceIo(format!("chmod temp dir failed: {e}")))
}

pub fn with_readonly_sqlite_snapshot<T, F>(
    db_path: &Path,
    backup_max_bytes: u64,
    reader: F,
) -> Result<T, AdapterError>
where
    F: FnOnce(&Connection) -> Result<T, AdapterError>,
{
    if has_relative_prefix_or_root(db_path)
        || (db_path.is_absolute() && !is_allowed_local_disk_path(db_path))
    {
        return Err(AdapterError::SourceIo(
            "refusing invalid or non-local SQLite path".into(),
        ));
    }
    let resolved_raw = fs::canonicalize(db_path)
        .map_err(|e| AdapterError::SourceIo(format!("sqlite path unreadable: {e}")))?;
    if !is_allowed_local_disk_path(&resolved_raw) {
        return Err(AdapterError::SourceIo(
            "refusing non-local SQLite database path".into(),
        ));
    }
    let resolved = strip_verbatim_disk(resolved_raw);
    let meta = validate_sqlite_files(&resolved)?;
    let wal_len = sidecar_meta(&resolved, "-wal").map_or(0, |m| m.len());
    let total_bytes = meta.len().saturating_add(wal_len);
    #[cfg(windows)]
    let effective_backup_max = backup_max_bytes.min(WINDOWS_LOCK_BYTE_CAP);
    #[cfg(not(windows))]
    let effective_backup_max = backup_max_bytes;
    if total_bytes > effective_backup_max {
        return read_large_db(&resolved, reader);
    }

    let tmp = TempDir::new()
        .map_err(|e| AdapterError::SourceIo(format!("create temp snapshot dir failed: {e}")))?;
    #[cfg(unix)]
    restrict_dir_mode(tmp.path())?;
    let snap_path = tmp.path().join("snapshot.sqlite");

    let mut copied = false;
    for _ in 0..IDLE_COPY_ATTEMPTS {
        let _ = validate_sqlite_files(&resolved)?;
        if try_consistent_idle_copy(&resolved, &snap_path, effective_backup_max) {
            copied = true;
            break;
        }
        if !is_idle_copy_safe(classify_source_mode(&resolved)) {
            break;
        }
    }

    if !copied {
        let _ = validate_sqlite_files(&resolved)?;
        match classify_source_mode(&resolved) {
            SqliteSourceMode::LiveWal | SqliteSourceMode::LiveRollbackJournal => {
                backup_via_online_api(&resolved, &snap_path)?;
            }
            SqliteSourceMode::IdleClean
            | SqliteSourceMode::IdleEmptyOrStaleWal
            | SqliteSourceMode::Inconsistent => {
                return Err(AdapterError::SourceIo(
                    "cannot safely open SQLite source with changing or inconsistent sidecars"
                        .into(),
                ));
            }
        }
    }

    let conn = Connection::open_with_flags(
        &snap_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| sqlite_error("open snapshot readonly failed", &e))?;
    reader(&conn)
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::sqlite_immutable_uri;

    #[test]
    fn sqlite_immutable_uri_formats_unix_and_windows_paths_and_rejects_unc()
    -> Result<(), Box<dyn std::error::Error>> {
        assert_eq!(
            sqlite_immutable_uri(Path::new("/tmp/a b/db#1?v=2%.sqlite"))?,
            "file:///tmp/a b/db%231%3Fv=2%25.sqlite?immutable=1"
        );
        assert_eq!(
            sqlite_immutable_uri(Path::new(r"\\?\C:\Users\a b\db#1?v=2%.sqlite"))?,
            "file:///C:/Users/a b/db%231%3Fv=2%25.sqlite?immutable=1"
        );
        assert_eq!(
            sqlite_immutable_uri(Path::new(r"D:\work\state.sqlite"))?,
            "file:///D:/work/state.sqlite?immutable=1"
        );
        for bad in [
            r"\\server\share\db.sqlite",
            "//server/share/db.sqlite",
            r"/\server\share\db.sqlite",
            r"\/server/share/db.sqlite",
            r"\\?\UNC\server\share\db.sqlite",
            r"\\?\Volume{1234}\db.sqlite",
            "relative/db.sqlite",
        ] {
            assert!(
                sqlite_immutable_uri(Path::new(bad)).is_err(),
                "expected URI refusal for {bad}"
            );
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn idle_copy_refuses_unreadable_wal_instead_of_skipping_it()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::TempDir::new()?;
        let db = dir.path().join("src.sqlite");
        let conn = rusqlite::Connection::open(&db)?;
        conn.execute("CREATE TABLE t (x INTEGER)", [])?;
        drop(conn);
        let wal = dir.path().join("src.sqlite-wal");
        std::fs::write(&wal, vec![1_u8; 256])?;
        std::fs::set_permissions(&wal, std::fs::Permissions::from_mode(0o000))?;
        let snap = dir.path().join("snap.sqlite");
        let ok = super::try_consistent_idle_copy(&db, &snap, 1024 * 1024);
        let _ = std::fs::set_permissions(&wal, std::fs::Permissions::from_mode(0o600));
        assert!(!ok, "unreadable -wal must never be silently skipped");
        Ok(())
    }

    #[test]
    fn classify_source_mode_covers_all_five_states_and_agrees_across_paths()
    -> Result<(), Box<dyn std::error::Error>> {
        use super::{SqliteSourceMode, classify_source_mode, with_readonly_sqlite_snapshot};

        let dir = tempfile::TempDir::new()?;

        // 1. IdleClean (no sidecars)
        let clean_db = dir.path().join("clean.sqlite");
        let conn = rusqlite::Connection::open(&clean_db)?;
        conn.execute("CREATE TABLE t (x INTEGER)", [])?;
        drop(conn);
        assert_eq!(classify_source_mode(&clean_db), SqliteSourceMode::IdleClean);

        // 2. IdleEmptyOrStaleWal (empty journal, stale zeroed shm + empty wal, orphaned nonempty wal)
        let wal_db = dir.path().join("wal.sqlite");
        let conn = rusqlite::Connection::open(&wal_db)?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.execute("CREATE TABLE t (x INTEGER)", [])?;
        conn.execute("INSERT INTO t VALUES (7)", [])?;
        drop(conn);
        assert_eq!(classify_source_mode(&wal_db), SqliteSourceMode::IdleClean);

        let journal = dir.path().join("wal.sqlite-journal");
        let shm = dir.path().join("wal.sqlite-shm");
        let wal = dir.path().join("wal.sqlite-wal");

        std::fs::write(&journal, [])?;
        assert_eq!(
            classify_source_mode(&wal_db),
            SqliteSourceMode::IdleEmptyOrStaleWal
        );
        std::fs::write(&shm, vec![0_u8; 32 * 1024])?;
        std::fs::write(&wal, [])?;
        assert_eq!(
            classify_source_mode(&wal_db),
            SqliteSourceMode::IdleEmptyOrStaleWal
        );

        // Non-empty journal beside WAL-header DB -> Inconsistent for BOTH small-DB and large-DB
        std::fs::remove_file(&shm)?;
        std::fs::remove_file(&wal)?;
        std::fs::write(&journal, b"stale-hot-journal")?;
        assert_eq!(
            classify_source_mode(&wal_db),
            SqliteSourceMode::Inconsistent
        );
        let small_err = with_readonly_sqlite_snapshot(&wal_db, 64 * 1024 * 1024, |_| Ok(()))
            .err()
            .ok_or("expected small-DB refusal on inconsistent journal")?
            .to_string();
        let large_err = with_readonly_sqlite_snapshot(&wal_db, 1, |_| Ok(()))
            .err()
            .ok_or("expected large-DB refusal on inconsistent journal")?
            .to_string();
        assert!(
            small_err.contains("inconsistent sidecars"),
            "unexpected small-DB error: {small_err}"
        );
        assert!(
            large_err.contains("inconsistent sidecars"),
            "unexpected large-DB error: {large_err}"
        );
        std::fs::remove_file(&journal)?;

        // Uninitialized -shm + non-empty -wal -> Inconsistent
        std::fs::write(&shm, vec![0_u8; 32 * 1024])?;
        std::fs::write(&wal, b"wal-bytes")?;
        assert_eq!(
            classify_source_mode(&wal_db),
            SqliteSourceMode::Inconsistent
        );
        std::fs::remove_file(&shm)?;
        // Orphaned non-empty -wal without -shm -> IdleEmptyOrStaleWal
        assert_eq!(
            classify_source_mode(&wal_db),
            SqliteSourceMode::IdleEmptyOrStaleWal
        );
        std::fs::remove_file(&wal)?;

        // 3. LiveWal (non-empty wal, and also empty wal after TRUNCATE checkpoint, with initialized shm)
        let live_wal_conn = rusqlite::Connection::open(&wal_db)?;
        live_wal_conn.execute("INSERT INTO t VALUES (8)", [])?;
        assert_eq!(classify_source_mode(&wal_db), SqliteSourceMode::LiveWal);
        live_wal_conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
        assert_eq!(std::fs::metadata(&wal)?.len(), 0);
        assert_eq!(classify_source_mode(&wal_db), SqliteSourceMode::LiveWal);
        // Empty -journal beside empty -wal + initialized -shm must NOT open live DB directly
        std::fs::write(&journal, [])?;
        assert_eq!(
            classify_source_mode(&wal_db),
            SqliteSourceMode::IdleEmptyOrStaleWal
        );
        std::fs::remove_file(&journal)?;
        drop(live_wal_conn);

        // 4. LiveRollbackJournal (non-empty journal + rollback header [1, 1])
        let rb_db = dir.path().join("rollback.sqlite");
        let rb_conn = rusqlite::Connection::open(&rb_db)?;
        rb_conn.execute_batch(
            "PRAGMA journal_mode=DELETE;
             CREATE TABLE t (x INTEGER);
             BEGIN IMMEDIATE;
             INSERT INTO t VALUES (42);",
        )?;
        assert_eq!(
            classify_source_mode(&rb_db),
            SqliteSourceMode::LiveRollbackJournal
        );
        drop(rb_conn);
        Ok(())
    }
}
