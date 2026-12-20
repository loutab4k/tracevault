use rusqlite::Connection;
use tempfile::TempDir;
use tv_index::{IndexReader, IndexWriter, SearchQuery, SqliteIndex};
use tv_spec::{DataRights, Sensitivity};

use super::{TestResult, sample_write};

#[test]
fn stable_pages_apply_after_filters_for_ranked_unranked_and_list_queries() -> TestResult {
    let temp = TempDir::new()?;
    let path = temp.path().join("index.sqlite");
    let index = SqliteIndex::open(&path)?;
    let old: SearchQuery = serde_json::from_str(r#"{"query":"matching","limit":1}"#)?;
    assert_eq!(old.offset, 0);
    for id in ["case-d", "case-c", "case-a", "case-b"] {
        let tags = if id == "case-a" {
            &["other", "other"]
        } else {
            &["tls", "tls"]
        };
        index.record_distilled_revision(&sample_write(
            id,
            1,
            DataRights::OwnOpen,
            Sensitivity::Normal,
            "matching",
            tags,
        )?)?;
    }
    assert_eq!(index.list_cases(2)?, index.list_cases_paged(2, 0)?);
    let second = index.list_cases_paged(2, 2)?;
    assert_eq!(second.len(), 2);
    assert_eq!(second[0].case_id.as_str(), "case-c");
    assert_eq!(second[1].case_id.as_str(), "case-d");
    for query in ["matching", ""] {
        let mut q = SearchQuery {
            query: query.into(),
            error_tag: Some("tls".into()),
            outcome: Some("success".into()),
            repo_id: Some("github.com/acme/demo".into()),
            date_from: Some("2026-12-03".into()),
            date_to: Some("2026-12-04".into()),
            ..old.clone()
        };
        for (page, id) in ["case-b", "case-c", "case-d"].into_iter().enumerate() {
            q.offset = u32::try_from(page)?;
            let hits = index.search_fts(&q)?;
            assert_eq!(hits.len(), 1);
            assert_eq!(hits[0].case_id.as_str(), id);
        }
        q.offset = u32::MAX;
        assert_eq!(index.search_fts(&q)?, []);
    }
    Ok(())
}

#[test]
fn normalized_tags_drive_search_and_newer_cards_replace_only_their_own_terms() -> TestResult {
    let temp = TempDir::new()?;
    let path = temp.path().join("index.sqlite");
    let index = SqliteIndex::open(&path)?;
    let db = Connection::open(&path)?;
    for (id, revision, tag) in [
        ("alpha", 2, "old"),
        ("bravo", 1, "keep"),
        ("alpha", 3, "new"),
        ("alpha", 1, "older"),
    ] {
        index.record_distilled_revision(&sample_write(
            id,
            revision,
            DataRights::OwnOpen,
            Sensitivity::Normal,
            tag,
            &[tag, tag],
        )?)?;
    }
    db.execute_batch("UPDATE cases SET error_tags_json='[]' WHERE case_id='alpha'")?;
    for query in ["", "new"] {
        let hits = index.search_fts(&SearchQuery {
            query: query.into(),
            error_tag: Some("new".into()),
            ..SearchQuery::default()
        })?;
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].case_id.as_str(), "alpha");
    }
    for old in ["old", "older"] {
        let hits = index.search_fts(&SearchQuery {
            query: old.into(),
            ..SearchQuery::default()
        })?;
        assert_eq!(hits, []);
    }
    let tags = db
        .prepare("SELECT tag FROM case_error_tags ORDER BY tag")?
        .query_map([], |r| r.get::<_, String>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(tags, ["keep", "new"]);
    Ok(())
}
