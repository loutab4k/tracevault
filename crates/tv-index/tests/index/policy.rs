use std::fs;

use rusqlite::Connection;
use tempfile::TempDir;
use tv_index::{
    IndexError, IndexReader, IndexWriter, SearchQuery, SearchableCardSource, SqliteIndex,
};
use tv_spec::{
    CaseId, CaseManifest, CaseManifestInit, Classification, DataRights, RevisionNumber, Sensitivity,
};

use super::{TestResult, sample_write};

#[test]
fn sqlite_blanks_restricted_cards_on_insert_and_escalation() -> TestResult {
    let temp = TempDir::new()?;
    let path = temp.path().join("index.sqlite");
    let index = SqliteIndex::open(&path)?;
    let db = rusqlite::Connection::open(&path)?;
    for (id, first, second) in [
        ("direct", 0, 1),
        ("later", 1, 2),
        ("older", 2, 1),
        ("policy", 1, 0),
    ] {
        if first != 0 {
            index.record_distilled_revision(&sample_write(
                id,
                first,
                DataRights::OwnOpen,
                Sensitivity::Normal,
                "clearsentinel",
                &["purgetag"],
            )?)?;
        }
        if first != 0 {
            db.execute_batch("PRAGMA wal_checkpoint(TRUNCATE)")?;
            assert!(contains(&fs::read(&path)?, "clearsentinel"));
        }
        if second == 0 {
            index.ratchet_classification(
                &CaseId::parse(id)?,
                Classification::new(DataRights::OwnPrivate, Sensitivity::Secret),
            )?;
        } else {
            index.record_distilled_revision(&sample_write(
                id,
                second,
                DataRights::ClientNda,
                Sensitivity::Secret,
                "restrictedsentinel",
                &["purgetag"],
            )?)?;
        }
        let blank: bool = db.query_row(
            "SELECT card_json = '{}' AND sanitized_excerpt = '' AND title = '[vault_only]'
             AND error_tags_json = '[]' AND NOT EXISTS (SELECT 1 FROM cases_fts WHERE case_id = ?1)
             FROM cases WHERE case_id = ?1",
            [id],
            |r| r.get(0),
        )?;
        assert!(blank, "{id}");
        let tags: i64 = db.query_row(
            "SELECT count(*) FROM case_error_tags WHERE case_id = ?1",
            [id],
            |r| r.get(0),
        )?;
        assert_eq!(tags, 0);
        let id = CaseId::parse(id)?;
        let summary = index.get_case(&id)?.ok_or("missing summary")?;
        assert!(!summary.allow_export);
        assert!(summary.classification.is_vault_only());
        assert_eq!(summary.title, "[vault_only]");
        if first != 0 {
            let rev = index
                .get_revision(&id, Some(RevisionNumber::new(first)?))?
                .ok_or("missing revision")?;
            assert_eq!(
                rev.original_classification,
                Classification::new(DataRights::OwnOpen, Sensitivity::Normal)
            );
            assert_eq!(rev.classification, summary.classification);
            assert!(!rev.allow_export);
        }
        for file in [&path, &path.with_extension("sqlite-wal")] {
            if file.exists() {
                let content = fs::read(file)?;
                for marker in ["clearsentinel", "purgetag", "restrictedsentinel"] {
                    assert!(!contains(&content, marker), "{id} {marker} {file:?}");
                }
            }
        }
    }
    Ok(())
}

fn contains(bytes: &[u8], marker: &str) -> bool {
    bytes
        .windows(marker.len())
        .any(|window| window == marker.as_bytes())
}

#[test]
fn export_veto_survives_backfill_weaker_revisions_and_reopen() -> TestResult {
    let dir = TempDir::new()?;
    let path = dir.path().join("index.sqlite");
    let id = CaseId::parse("policy")?;
    let index = SqliteIndex::open(&path)?;
    let open = Classification::new(DataRights::OwnOpen, Sensitivity::Normal);
    let private = Classification::new(DataRights::OwnPrivate, Sensitivity::Normal);
    for (rev, class, export) in [(2, open, true), (1, private, false), (3, open, true)] {
        let mut write = sample_write(
            id.as_str(),
            rev,
            class.data_rights(),
            class.sensitivity(),
            "title",
            &["network"],
        )?;
        let mut init: CaseManifestInit =
            serde_json::from_value(serde_json::to_value(&write.manifest)?)?;
        init.allow_export = export;
        write.manifest = CaseManifest::new(init)?;
        index.record_distilled_revision(&write)?;
        assert_eq!(
            index.get_case(&id)?.ok_or("missing summary")?.allow_export,
            rev == 2
        );
    }
    drop(index);
    let index = SqliteIndex::open(&path)?;
    assert_eq!(index.ratchet_classification(&id, open)?, private);
    let summary = index.get_case(&id)?.ok_or("missing summary")?;
    assert_eq!(summary.latest_revision.get(), 3);
    assert!(!summary.allow_export);
    for (n, original) in [(1, private), (2, open), (3, open)] {
        let rev = index
            .get_revision(&id, Some(RevisionNumber::new(n)?))?
            .ok_or("missing revision")?;
        assert_eq!(rev.original_classification, original);
        assert_eq!(rev.classification, private);
        assert!(!rev.allow_export);
    }
    let db = Connection::open(&path)?;
    let widened: u32 = db.query_row(
        "SELECT COUNT(*) FROM revisions WHERE allow_export != 0 OR data_rights != 'own_private'",
        [],
        |r| r.get(0),
    )?;
    assert_eq!(widened, 0);
    assert!(
        index
            .get_searchable_card(&id, Some(&[DataRights::OwnPrivate]))?
            .is_some()
    );
    Ok(())
}

#[test]
fn failed_escalation_rolls_back_policy_search_and_metadata() -> TestResult {
    let dir = TempDir::new()?;
    let path = dir.path().join("index.sqlite");
    let index = SqliteIndex::open(&path)?;
    let first = sample_write(
        "rollback",
        1,
        DataRights::OwnOpen,
        Sensitivity::Normal,
        "Visible",
        &["network"],
    )?;
    let id = first.manifest.case_id();
    index.record_distilled_revision(&first)?;
    let reader = SqliteIndex::open_readonly(&path)?;
    let before = reader.get_revision(id, None)?;
    let db = Connection::open(&path)?;
    db.execute_batch(
        "CREATE TRIGGER fault BEFORE INSERT ON revisions BEGIN SELECT RAISE(ABORT, 'inject'); END;",
    )?;
    let second = sample_write(
        id.as_str(),
        2,
        DataRights::OwnPrivate,
        Sensitivity::Secret,
        "Restricted",
        &["other"],
    )?;
    assert!(
        matches!(index.record_distilled_revision(&second), Err(IndexError::Storage(message)) if message.contains("inject"))
    );
    assert_eq!(reader.get_revision(id, None)?, before);
    let query = SearchQuery {
        query: "Visible".into(),
        error_tag: Some("network".into()),
        ..SearchQuery::default()
    };
    assert_eq!(reader.search_fts(&query)?.len(), 1);
    assert_eq!(
        reader.get_searchable_card_json(id)?,
        Some(serde_json::to_string(&first.card)?)
    );
    db.execute_batch("DROP TRIGGER fault")?;
    index.record_distilled_revision(&second)?;
    assert!(reader.get_searchable_card(id, None)?.is_none());
    assert_eq!(reader.search_fts(&query)?, []);
    Ok(())
}

#[test]
fn card_source_intersects_filters_and_checks_older_evidence_in_both_paths() -> TestResult {
    let dir = TempDir::new()?;
    let path = dir.path().join("index.sqlite");
    let index = SqliteIndex::open(&path)?;
    let reader = SqliteIndex::open_readonly(&path)?;
    let source: &dyn SearchableCardSource = &reader;
    for (id, repo, rights) in [
        ("open", "repo-a", DataRights::OwnOpen),
        ("private", "repo-a", DataRights::OwnPrivate),
        ("other", "repo-b", DataRights::OwnOpen),
        ("hidden", "repo-a", DataRights::ClientNda),
    ] {
        for rev in 1..=2 {
            let sensitivity = if rights == DataRights::ClientNda {
                Sensitivity::Secret
            } else {
                Sensitivity::Normal
            };
            let mut write = sample_write(id, rev, rights, sensitivity, "title", &[])?;
            let mut init: CaseManifestInit =
                serde_json::from_value(serde_json::to_value(&write.manifest)?)?;
            init.project.repo_id = Some(repo.to_owned());
            write.manifest = CaseManifest::new(init)?;
            index.record_distilled_revision(&write)?;
        }
    }
    let rights = [DataRights::OwnOpen, DataRights::ClientNda];
    let rows = source.list_searchable_cards(Some(&rights), Some("repo-a"))?;
    assert_eq!(rows.len(), 1);
    let id = CaseId::parse("open")?;
    assert_eq!(rows[0].case_id, id);
    assert_eq!(
        source.get_searchable_card(&id, Some(&rights))?.as_ref(),
        rows.first()
    );
    assert_eq!(source.list_searchable_cards(None, None)?.len(), 3);
    assert_eq!(source.list_searchable_cards(Some(&[]), None)?, []);
    assert_eq!(
        source.list_searchable_cards(None, Some("repo-a' OR 1=1 --"))?,
        []
    );
    assert!(
        source
            .get_searchable_card(&id, Some(&[DataRights::OwnPrivate]))?
            .is_none()
    );
    assert!(
        source
            .get_searchable_card(&CaseId::parse("hidden")?, Some(&rights))?
            .is_none()
    );
    let db = Connection::open(&path)?;
    db.execute_batch(
        "UPDATE revisions SET sensitivity='secret' WHERE case_id='open' AND revision=1",
    )?;
    assert!(source.get_searchable_card(&id, None)?.is_none());
    assert_eq!(
        source.list_searchable_cards(Some(&rights), Some("repo-a"))?,
        []
    );
    for query in ["", "title"] {
        let hits = reader.search_fts(&SearchQuery {
            query: query.into(),
            ..SearchQuery::default()
        })?;
        assert!(hits.iter().all(|hit| hit.case_id != id));
    }
    Ok(())
}

#[test]
fn older_vetoes_survive_a_subsequent_policy_write() -> TestResult {
    let dir = TempDir::new()?;
    let path = dir.path().join("index.sqlite");
    let index = SqliteIndex::open(&path)?;
    let db = Connection::open(&path)?;
    let id = CaseId::parse("legacy")?;
    for rev in [1, 2] {
        index.record_distilled_revision(&sample_write(
            id.as_str(),
            rev,
            DataRights::OwnOpen,
            Sensitivity::Normal,
            "visible",
            &["demo"],
        )?)?;
    }
    db.execute_batch(
        "UPDATE revisions SET original_sensitivity='secret', allow_export=0 WHERE revision=1",
    )?;
    let case = index.get_case(&id)?.ok_or("missing case")?;
    assert!(!case.allow_export);
    assert_eq!(case.title, "[vault_only]");
    assert!(index.get_searchable_card(&id, None)?.is_none());
    let stronger = Classification::new(DataRights::OwnPrivate, Sensitivity::Normal);
    let effective = index.ratchet_classification(&id, stronger)?;
    assert!(effective.is_vault_only());
    let stale: u32 = db.query_row(
        "SELECT count(*) FROM revisions WHERE sensitivity!='secret' OR allow_export!=0",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(stale, 0);
    let leaked: u32 = db.query_row(
        "SELECT count(*) FROM cases WHERE allow_export!=0 OR title!='[vault_only]' OR card_json!='{}'",[],|row|row.get(0)
    )?;
    assert_eq!(leaked, 0);
    Ok(())
}

#[test]
fn separate_writers_cannot_lose_policy_tightening_or_the_latest_revision() -> TestResult {
    let dir = TempDir::new()?;
    let path = dir.path().join("index.sqlite");
    let writer = SqliteIndex::open(&path)?;
    let second = SqliteIndex::open(&path)?;
    let reader = SqliteIndex::open_readonly(&path)?;
    let open = |rev| {
        sample_write(
            "writers",
            rev,
            DataRights::OwnOpen,
            Sensitivity::Normal,
            "clear",
            &["search"],
        )
    };
    writer.record_distilled_revision(&open(1)?)?;
    let secret = sample_write(
        "writers",
        2,
        DataRights::OwnPrivate,
        Sensitivity::Secret,
        "secret",
        &["private"],
    )?;
    let latest = open(3)?;
    let id = secret.manifest.case_id();
    let start = std::sync::Barrier::new(2);
    std::thread::scope(|scope| -> TestResult {
        let other = scope.spawn(|| {
            start.wait();
            second.record_distilled_revision(&latest)
        });
        start.wait();
        writer.record_distilled_revision(&secret)?;
        other.join().map_err(|_| "second writer failed")??;
        Ok(())
    })?;
    let case = reader.get_case(id)?.ok_or("missing summary")?;
    assert_eq!(case.latest_revision.get(), 3);
    assert_eq!(case.classification, secret.manifest.classification());
    assert_eq!(case.title, "[vault_only]");
    assert!(!case.allow_export);
    for rev in 1..=3 {
        let record = reader
            .get_revision(id, Some(RevisionNumber::new(rev)?))?
            .ok_or("missing revision")?;
        assert_eq!(record.classification, case.classification);
        assert_eq!(record.original_classification.is_vault_only(), rev == 2);
        assert!(!record.allow_export);
    }
    assert_eq!(reader.search_fts(&SearchQuery::default())?, []);
    let db = Connection::open(&path)?;
    assert_eq!(
        db.query_row("SELECT COUNT(*) FROM pending_purges", [], |r| r
            .get::<_, u32>(0))?,
        0
    );
    Ok(())
}
