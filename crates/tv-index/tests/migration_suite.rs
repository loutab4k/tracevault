use rusqlite::Connection;
use tempfile::TempDir;
use tv_index::{IndexReader, IndexWriter, SearchQuery, SqliteIndex};
use tv_spec::{CaseId, Classification, DataRights, Sensitivity};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn legacy_index(db: &Connection) -> rusqlite::Result<()> {
    db.execute_batch(include_str!("fixtures/legacy.sql"))?;
    db.execute_batch(r#"
        INSERT INTO cases VALUES
          ('alpha', 2, 'own_open', 'normal', 'exact', 'repo', 'success', 'Alpha', '1','2',
            '{"title":"Alpha","goal":"searchphrase","what_worked":["remedy"],"dead_ends":["fallback"]}',
            '["tls","tls"]','first'),
          ('bravo', 1, 'own_private', 'secret', 'exact', NULL, 'error', 'oldrestrictedtitle', '1','1',
            '{"title":"oldrestrictedtitle"}','["leaktag"]','oldrestrictedexcerpt'),
          ('charlie', 1, 'own_open', 'normal', 'exact', 'repo', 'success', 'Charlie', '1','1',
            '{}','[]','third');
        INSERT INTO revisions
          (case_id, revision, data_rights, sensitivity, link_confidence, state, manifest_sha256, created_at)
          SELECT case_id, 1, data_rights, sensitivity, 'exact', 'replicated_secondary',
            lower(hex(zeroblob(32))), '1' FROM cases;
        INSERT INTO revisions
          (case_id, revision, data_rights, sensitivity, link_confidence, state, manifest_sha256, created_at)
          VALUES ('alpha', 2, 'own_open', 'normal', 'exact', 'distilled', lower(hex(zeroblob(32))), '2');
        INSERT INTO cases_fts(rowid, case_id, title, goal) VALUES
          (90, 'charlie', 'Charlie', ''),
          (91, 'alpha', 'Alpha', 'searchphrase'),
          (92, 'bravo', 'oldrestrictedtitle', 'oldrestrictedexcerpt');
    "#)
}

fn plan(db: &Connection, sql: &str) -> rusqlite::Result<Vec<String>> {
    db.prepare(&format!("EXPLAIN QUERY PLAN {sql}"))?
        .query_map([], |row| row.get(3))?
        .collect()
}

#[test]
fn filters_and_state_writes_use_covering_keys() -> TestResult {
    let dir = TempDir::new()?;
    let path = dir.path().join("index.sqlite");
    let _writer = SqliteIndex::open(&path)?;
    let db = Connection::open(&path)?;
    let artifacts = plan(
        &db,
        "UPDATE artifacts SET state = 'uploaded_primary' WHERE case_id = 'alpha' AND revision = 2",
    )?;
    assert!(
        artifacts
            .iter()
            .any(|s| s.contains("idx_artifacts_case_rev")),
        "{artifacts:?}"
    );
    let tags = plan(&db, "SELECT case_id FROM case_error_tags WHERE tag = 'tls'")?;
    let lookup = plan(
        &db,
        "DELETE FROM case_fts_map WHERE case_id = 'alpha' RETURNING fts_rowid",
    )?;
    assert!(
        lookup
            .iter()
            .any(|s| s.contains("SEARCH case_fts_map") && s.contains("case_id=?")),
        "{lookup:?}"
    );
    let fts = plan(&db, "DELETE FROM cases_fts WHERE rowid = 91")?;
    assert!(
        fts.iter()
            .any(|s| s.contains("VIRTUAL TABLE INDEX") && s.contains('=')),
        "{fts:?}"
    );
    assert!(
        tags.iter()
            .any(|s| s.contains("SEARCH case_error_tags") && s.contains("tag=?")),
        "{tags:?}"
    );
    let cleanup = plan(&db, "DELETE FROM case_error_tags WHERE case_id = 'alpha'")?;
    assert!(
        cleanup
            .iter()
            .any(|s| s.contains("SEARCH case_error_tags") && s.contains("case_id=?")),
        "{cleanup:?}"
    );
    Ok(())
}

#[test]
fn legacy_upgrade_rolls_back_retries_and_preserves_searchable_rows() -> TestResult {
    let dir = TempDir::new()?;
    let path = dir.path().join("index.sqlite");
    let db = Connection::open(&path)?;
    legacy_index(&db)?;
    db.execute_batch(
        "ALTER TABLE revisions ADD COLUMN original_data_rights TEXT;
        UPDATE revisions SET original_data_rights = 'own_open' WHERE case_id = 'bravo';
        CREATE TRIGGER fault BEFORE UPDATE ON cases BEGIN SELECT RAISE(ABORT, 'inject'); END;",
    )?;
    assert!(
        matches!(SqliteIndex::open(&path), Err(tv_index::IndexError::Storage(message)) if message.contains("inject"))
    );
    let db = Connection::open(&path)?;
    assert!(!db.column_exists(None, "cases", "allow_export")?);
    assert!(!db.table_exists(None, "case_error_tags")?);
    db.execute_batch("DROP TRIGGER fault")?;
    let id = CaseId::parse("alpha")?;
    let secret = CaseId::parse("bravo")?;
    for _ in 0..2 {
        let index = SqliteIndex::open(&path)?;
        assert!(index.integrity_check()?);
        let db = Connection::open(&path)?;
        assert!(db.column_exists(None, "revisions", "original_sensitivity")?);
        assert!(db.column_exists(None, "revisions", "allow_export")?);
        let backfill: (u32, bool, String) = db.query_row(
            "SELECT latest_verified_revision,allow_export,title FROM cases WHERE case_id='alpha'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )?;
        assert_eq!(backfill, (1, true, "Alpha".into()));
        let restricted: (String, bool, String) = db.query_row(
            "SELECT title,allow_export,card_json FROM cases WHERE case_id='bravo'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )?;
        assert_eq!(restricted, ("[vault_only]".into(), false, "{}".into()));
        let saved: (String,String,bool) = db.query_row(
            "SELECT original_data_rights,original_sensitivity,allow_export FROM revisions WHERE case_id='bravo'",[],
            |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?)))?;
        assert_eq!(saved, ("own_open".into(), "secret".into(), false));
        assert!(index.get_searchable_card_json(&secret)?.is_none());
        let hits = index.search_fts(&SearchQuery {
            query: "searchphrase".into(),
            error_tag: Some("tls".into()),
            ..SearchQuery::default()
        })?;
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].case_id, id);
        assert_eq!(
            db.query_row("SELECT COUNT(*) FROM case_error_tags", [], |row| row
                .get::<_, u32>(0))?,
            1
        );
        assert_eq!(
            db.query_row("SELECT COUNT(*) FROM cases_fts", [], |row| row
                .get::<_, u32>(0))?,
            2
        );
    }
    let index = SqliteIndex::open(&path)?;
    index.ratchet_classification(
        &id,
        Classification::new(DataRights::ClientNda, Sensitivity::Secret),
    )?;
    let remaining: String = db.query_row("SELECT case_id FROM cases_fts", [], |row| row.get(0))?;
    assert_eq!(remaining, "charlie");
    Ok(())
}

#[test]
fn old_readonly_index_never_exposes_titles_or_writes_schema() -> TestResult {
    let dir = TempDir::new()?;
    let path = dir.path().join("index.sqlite");
    let db = Connection::open(&path)?;
    legacy_index(&db)?;
    let reader = SqliteIndex::open_readonly(&path)?;
    let restricted = reader
        .get_case(&CaseId::parse("bravo")?)?
        .ok_or("case missing")?;
    assert_eq!(restricted.title, "[vault_only]");
    let hits = reader.search_fts(&SearchQuery {
        error_tag: Some("tls".into()),
        ..SearchQuery::default()
    })?;
    assert_eq!(hits.len(), 1);
    assert!(!db.column_exists(None, "cases", "allow_export")?);
    assert!(!db.table_exists(None, "case_error_tags")?);
    Ok(())
}

#[test]
fn file_connections_apply_memory_limits_and_writers_enable_secure_delete() -> TestResult {
    use rusqlite::OpenFlags;
    use tv_index::schema::configure_pragmas;
    let dir = TempDir::new()?;
    let path = dir.path().join("index.sqlite");
    let writer = SqliteIndex::open(&path)?;
    let db = Connection::open(&path)?;
    let ro = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    for (conn, read_only) in [(&db, false), (&ro, true)] {
        configure_pragmas(conn, read_only)?;
        for (setting, expected) in [
            ("cache_size", -16384),
            ("temp_store", 2),
            ("mmap_size", 67_108_864),
            ("foreign_keys", 1),
        ] {
            let value: i64 = conn.pragma_query_value(None, setting, |row| row.get(0))?;
            assert_eq!(value, expected, "{setting}");
        }
    }
    assert!(db.pragma_query_value(None, "secure_delete", |row| row.get::<_, bool>(0))?);
    assert_eq!(
        db.query_row(
            "SELECT v FROM cases_fts_config WHERE k='secure-delete'",
            [],
            |r| r.get::<_, u32>(0)
        )?,
        1
    );
    assert!(writer.integrity_check()?);
    Ok(())
}

#[test]
fn migration_removes_legacy_title_excerpt_tags_and_stale_fts_terms_from_disk() -> TestResult {
    let dir = TempDir::new()?;
    let path = dir.path().join("index.sqlite");
    let db = Connection::open(&path)?;
    legacy_index(&db)?;
    db.execute_batch(
        "PRAGMA secure_delete=OFF;
         INSERT INTO cases_fts (case_id,title,goal) VALUES ('bravo','obsoleteprivateword','sensitivecontent');
         DELETE FROM cases_fts WHERE case_id = 'bravo';"
    )?;
    let before = std::fs::read(&path)?;
    let contains = |data: &[u8], s: &str| data.windows(s.len()).any(|w| w == s.as_bytes());
    assert!(contains(&before, "oldrestrictedtitle"));
    let index = SqliteIndex::open(&path)?;
    assert!(index.integrity_check()?);
    for file in [&path, &path.with_extension("sqlite-wal")] {
        if file.try_exists()? {
            let data = std::fs::read(file)?;
            for marker in [
                "oldrestrictedtitle",
                "oldrestrictedexcerpt",
                "leaktag",
                "obsoleteprivateword",
                "sensitivecontent",
            ] {
                assert!(!contains(&data, marker), "retained {marker} in {file:?}");
            }
        }
    }
    Ok(())
}

#[test]
fn stale_restricted_history_cannot_expose_an_open_latest_revision_before_or_after_migration()
-> TestResult {
    let dir = TempDir::new()?;
    let path = dir.path().join("index.sqlite");
    let db = Connection::open(&path)?;
    legacy_index(&db)?;
    db.execute_batch(
        "UPDATE revisions SET sensitivity='secret' WHERE case_id='alpha' AND revision=1",
    )?;
    let id = CaseId::parse("alpha")?;
    for read_only in [true, false] {
        let index = if read_only {
            SqliteIndex::open_readonly(&path)?
        } else {
            SqliteIndex::open(&path)?.into_readonly()
        };
        assert!(index.get_searchable_card_json(&id)?.is_none());
        let case = index.get_case(&id)?.ok_or("missing case")?;
        assert_eq!(case.title, "[vault_only]");
        assert!(!case.allow_export);
        assert_eq!(index.stats()?.vault_only_cases, 2);
        assert_eq!(index.stats()?.searchable_cases, 1);
        let rev = index.get_revision(&id, None)?.ok_or("missing revision")?;
        assert!(rev.classification.is_vault_only());
        assert!(!rev.allow_export);
    }
    Ok(())
}

#[test]
fn legacy_reader_sees_replaced_tags_after_a_concurrent_upgrade() -> TestResult {
    let dir = TempDir::new()?;
    let path = dir.path().join("index.sqlite");
    let db = Connection::open(&path)?;
    legacy_index(&db)?;
    let reader = SqliteIndex::open_readonly(&path)?;
    let search = |tag: &str| {
        reader.search_fts(&SearchQuery {
            error_tag: Some(tag.into()),
            ..SearchQuery::default()
        })
    };
    assert_eq!(search("tls")?.len(), 1);
    let _writer = SqliteIndex::open(&path)?;
    db.execute_batch(
        r#"BEGIN IMMEDIATE;
           UPDATE cases SET error_tags_json='["new"]',allow_export=0 WHERE case_id='alpha';
           DELETE FROM case_error_tags WHERE case_id='alpha';
           INSERT INTO case_error_tags VALUES ('new','alpha');
           COMMIT;"#,
    )?;
    assert_eq!(search("tls")?, []);
    assert_eq!(search("new")?.len(), 1);
    let case = reader
        .get_case(&CaseId::parse("alpha")?)?
        .ok_or("missing alpha")?;
    assert!(!case.allow_export);
    Ok(())
}

#[test]
fn newer_schema_is_rejected_without_downgrading_it() -> TestResult {
    let dir = TempDir::new()?;
    let path = dir.path().join("index.sqlite");
    let db = Connection::open(&path)?;
    legacy_index(&db)?;
    db.pragma_update(None, "user_version", 100)?;
    assert!(SqliteIndex::open_readonly(&path).is_err());
    assert!(SqliteIndex::open(&path).is_err());
    assert_eq!(
        db.pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))?,
        100
    );
    assert!(!db.table_exists(None, "case_error_tags")?);
    Ok(())
}

fn create_v1_index(path: &std::path::Path) -> TestResult {
    let db = Connection::open(path)?;
    db.execute_batch(
        r#"
        PRAGMA journal_mode = WAL;
        CREATE TABLE cases (
            case_id TEXT PRIMARY KEY,
            latest_revision INTEGER NOT NULL,
            latest_verified_revision INTEGER,
            allow_export INTEGER NOT NULL DEFAULT 1,
            data_rights TEXT NOT NULL,
            sensitivity TEXT NOT NULL,
            link_confidence TEXT NOT NULL,
            repo_id TEXT,
            outcome TEXT NOT NULL,
            title TEXT NOT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            card_json TEXT NOT NULL,
            error_tags_json TEXT NOT NULL,
            sanitized_excerpt TEXT NOT NULL
        );
        CREATE TABLE revisions (
            case_id TEXT NOT NULL REFERENCES cases(case_id),
            revision INTEGER NOT NULL,
            data_rights TEXT NOT NULL,
            sensitivity TEXT NOT NULL,
            link_confidence TEXT NOT NULL,
            allow_export INTEGER NOT NULL DEFAULT 1,
            original_data_rights TEXT,
            original_sensitivity TEXT,
            state TEXT NOT NULL,
            snapshot_id TEXT,
            manifest_sha256 TEXT NOT NULL,
            verified_at TEXT,
            sanitized_objects_json TEXT NOT NULL DEFAULT '{}',
            created_at TEXT NOT NULL,
            PRIMARY KEY (case_id, revision)
        );
        CREATE TABLE artifacts (
            artifact_id TEXT NOT NULL,
            case_id TEXT NOT NULL,
            revision INTEGER NOT NULL,
            source TEXT NOT NULL,
            storage_kind TEXT NOT NULL,
            source_path TEXT NOT NULL,
            raw_sha256 TEXT NOT NULL,
            size_bytes INTEGER NOT NULL,
            state TEXT NOT NULL,
            PRIMARY KEY (artifact_id, case_id, revision)
        );
        CREATE TABLE case_error_tags (tag TEXT NOT NULL, case_id TEXT NOT NULL, PRIMARY KEY (tag, case_id)) WITHOUT ROWID;
        CREATE TABLE case_fts_map (fts_rowid INTEGER PRIMARY KEY, case_id TEXT NOT NULL UNIQUE);
        CREATE TABLE pending_purges (generation INTEGER PRIMARY KEY AUTOINCREMENT);
        CREATE VIRTUAL TABLE cases_fts USING fts5(case_id UNINDEXED, title, goal, what_worked, dead_ends, error_tags, sanitized_excerpt);
        INSERT INTO cases VALUES ('v1-case', 1, 1, 1, 'own_open', 'normal', 'exact', 'repo', 'success', 'V1 Title', '1', '1', '{"title":"V1 Title"}', '[]', 'v1 excerpt');
        INSERT INTO revisions VALUES ('v1-case', 1, 'own_open', 'normal', 'exact', 1, 'own_open', 'normal', 'restored_verified', NULL, lower(hex(zeroblob(32))), '1', '{}', '1');
        PRAGMA user_version = 1;
        "#,
    )?;
    Ok(())
}

#[test]
fn v1_to_v2_migration_creates_private_backup_is_idempotent_and_supports_readonly_v1() -> TestResult
{
    let dir = TempDir::new()?;
    let path = dir.path().join("index.sqlite");
    create_v1_index(&path)?;

    let ro_v1 = SqliteIndex::open_readonly(&path)?;
    let case_id = CaseId::parse("v1-case")?;
    let summary = ro_v1.get_case(&case_id)?.ok_or("missing v1-case")?;
    assert_eq!(summary.title, "V1 Title");
    assert!(!summary.benchmark_candidate);
    assert_eq!(summary.parent_session_id, None);
    drop(ro_v1);

    let index = SqliteIndex::open(&path)?;
    assert!(index.integrity_check()?);
    let bak = dir.path().join("index.sqlite.v1.bak");
    let bak_meta = std::fs::symlink_metadata(&bak)?;
    assert!(bak_meta.is_file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        assert_eq!(bak_meta.nlink(), 1);
        assert_eq!(bak_meta.permissions().mode() & 0o077, 0);
    }
    let bak_conn = Connection::open(&bak)?;
    let bak_version: i64 = bak_conn.pragma_query_value(None, "user_version", |r| r.get(0))?;
    assert_eq!(bak_version, 1);
    let bak_title: String = bak_conn.query_row(
        "SELECT title FROM cases WHERE case_id = 'v1-case'",
        [],
        |r| r.get(0),
    )?;
    assert_eq!(bak_title, "V1 Title");
    drop(bak_conn);

    let live_conn = Connection::open(&path)?;
    let live_version: i64 = live_conn.pragma_query_value(None, "user_version", |r| r.get(0))?;
    assert_eq!(live_version, 2);
    assert!(live_conn.column_exists(None, "cases", "benchmark_candidate")?);
    assert!(live_conn.column_exists(None, "cases", "parent_session_id")?);
    live_conn.execute(
        "UPDATE cases SET benchmark_candidate = 1, parent_session_id = 't3:root-1' WHERE case_id = 'v1-case'",
        [],
    )?;
    drop(live_conn);

    let benchmarks = index.list_benchmark_cases(10)?;
    assert_eq!(benchmarks.len(), 1);
    assert_eq!(benchmarks[0].case_id, case_id);
    assert!(benchmarks[0].benchmark_candidate);
    assert_eq!(
        benchmarks[0].parent_session_id.as_deref(),
        Some("t3:root-1")
    );

    index.ratchet_classification(
        &case_id,
        Classification::new(DataRights::ClientNda, Sensitivity::Secret),
    )?;
    let restricted = index.get_case(&case_id)?.ok_or("missing restricted")?;
    assert_eq!(restricted.title, "[vault_only]");
    assert_eq!(restricted.parent_session_id, None);

    let retry_dir = TempDir::new()?;
    let retry_path = retry_dir.path().join("index.sqlite");
    create_v1_index(&retry_path)?;
    let retry_bak = retry_dir.path().join("index.sqlite.v1.bak");
    std::fs::write(&retry_bak, b"existing-valid-backup")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&retry_bak, std::fs::Permissions::from_mode(0o600))?;
    }
    let reopened = SqliteIndex::open(&retry_path)?;
    assert!(reopened.integrity_check()?);
    assert_eq!(std::fs::read(&retry_bak)?, b"existing-valid-backup");

    #[cfg(unix)]
    {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let bad_dir = TempDir::new()?;
        let bad_path = bad_dir.path().join("index.sqlite");
        create_v1_index(&bad_path)?;
        let bad_bak = bad_dir.path().join("index.sqlite.v1.bak");
        symlink(&bad_path, &bad_bak)?;
        assert!(SqliteIndex::open(&bad_path).is_err());

        std::fs::remove_file(&bad_bak)?;
        std::fs::write(&bad_bak, b"world-readable")?;
        std::fs::set_permissions(&bad_bak, std::fs::Permissions::from_mode(0o644))?;
        assert!(SqliteIndex::open(&bad_path).is_err());
    }
    Ok(())
}

#[test]
fn transient_busy_reader_retries_checkpoint_purge_and_pinned_reader_returns_promptly() -> TestResult
{
    let dir = TempDir::new()?;
    let path = dir.path().join("index.sqlite");
    let index = SqliteIndex::open(&path)?;
    let pinned = Connection::open(&path)?;
    pinned.execute_batch(
        "INSERT INTO cases (case_id,latest_revision,data_rights,sensitivity,link_confidence,
            outcome,title,created_at,updated_at,card_json,error_tags_json,sanitized_excerpt)
         VALUES ('transient',1,'own_open','normal','exact','success','TransientTitle','1','1','{}','[]',''),
                ('pinned-fast',1,'own_open','normal','exact','success','PinnedTitle','1','1','{}','[]','');
         INSERT INTO revisions (case_id,revision,data_rights,sensitivity,link_confidence,
            state,manifest_sha256,created_at)
         VALUES ('transient',1,'own_open','normal','exact','distilled',lower(hex(zeroblob(32))),'1'),
                ('pinned-fast',1,'own_open','normal','exact','distilled',lower(hex(zeroblob(32))),'1');
         PRAGMA wal_checkpoint(TRUNCATE);
         BEGIN;",
    )?;
    let _: String = pinned.query_row("SELECT title FROM cases LIMIT 1", [], |r| r.get(0))?;

    let handle = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(40));
        let _ = pinned.execute_batch("ROLLBACK");
    });
    let id = CaseId::parse("transient")?;
    let effective = index.ratchet_classification(
        &id,
        Classification::new(DataRights::ClientNda, Sensitivity::Secret),
    )?;
    let _ = handle.join();
    assert_eq!(effective.data_rights(), DataRights::ClientNda);
    assert_eq!(index.get_case(&id)?.ok_or("missing")?.title, "[vault_only]");

    let held = Connection::open(&path)?;
    held.execute_batch("BEGIN;")?;
    let _: String = held.query_row("SELECT title FROM cases LIMIT 1", [], |r| r.get(0))?;
    let started = std::time::Instant::now();
    let pinned_id = CaseId::parse("pinned-fast")?;
    let result = index.ratchet_classification(
        &pinned_id,
        Classification::new(DataRights::ClientNda, Sensitivity::Secret),
    );
    assert!(result.is_err());
    assert!(started.elapsed() < std::time::Duration::from_secs(2));
    held.execute_batch("ROLLBACK")?;
    Ok(())
}
