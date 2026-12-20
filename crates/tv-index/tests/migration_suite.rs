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
            SqliteIndex::open(&path)?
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
