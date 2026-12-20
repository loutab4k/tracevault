use std::collections::BTreeMap;

use tempfile::TempDir;
use tv_index::{
    DistilledRevisionWrite, IndexError, IndexReader, IndexWriter, SearchQuery, SecureCache,
    SqliteIndex,
};
use tv_spec::{
    ArtifactState, Blake3Digest, CaseCard, CaseId, CaseManifest, CaseManifestInit, CaseMetrics,
    CaseSignals, Classification, DataRights, HexDigest64, LinkConfidence, ProjectMetadata,
    ProvenanceMetadata, RevisionNumber, SafeRelPath, Sensitivity, SnapshotId, TransitionGuards,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn sample_write(
    case_id: &str,
    rev: u32,
    dr: DataRights,
    sens: Sensitivity,
    title: &str,
    tags: &[&str],
) -> Result<DistilledRevisionWrite, Box<dyn std::error::Error>> {
    let cid = CaseId::parse(case_id)?;
    let revision = RevisionNumber::new(rev)?;
    let mut files_sha256 = BTreeMap::new();
    let mut files_blake3 = BTreeMap::new();
    let card_rel = SafeRelPath::parse("distilled/card.json")?;
    let sha = HexDigest64::parse("sha256", "a".repeat(64))?;
    let b3 = Blake3Digest::parse("b".repeat(64))?;
    files_sha256.insert(card_rel.clone(), sha.clone());
    files_blake3.insert(card_rel, b3);

    let manifest = CaseManifest::new(CaseManifestInit {
        schema_version: "0.2".to_owned(),
        case_id: cid.clone(),
        revision,
        data_rights: dr,
        sensitivity: sens,
        link_confidence: LinkConfidence::Exact,
        project: ProjectMetadata {
            repo_id: Some("github.com/acme/demo".to_owned()),
            cwd_hash: None,
            branch: Some("main".to_owned()),
            base_commit: None,
            final_commit: None,
        },
        provenance: ProvenanceMetadata {
            clients: vec!["t3".to_owned()],
            models: Some(vec!["gpt-5".to_owned()]),
            home_rules_sha: None,
            dotfiles_sha: None,
        },
        signals: CaseSignals {
            outcome: "success".to_owned(),
            verification_ran: true,
            tests_passed: true,
            human_corrections: 0,
            benchmark_candidate: false,
        },
        artifacts: Vec::new(),
        files_sha256,
        files_blake3,
    })?;

    let card = CaseCard {
        case_id: cid,
        title: title.to_owned(),
        repo_id: Some("github.com/acme/demo".to_owned()),
        stack: vec!["rust".to_owned()],
        goal: format!("Goal for {title}"),
        outcome: "success".to_owned(),
        what_worked: vec!["Upgraded TLS stack".to_owned()],
        dead_ends: Vec::new(),
        error_tags: tags.iter().map(|s| (*s).to_owned()).collect(),
        verification_commands: vec!["cargo test".to_owned()],
        metrics: CaseMetrics {
            event_count: 5,
            tool_calls: 2,
            duration_sec: 30,
            models: vec!["gpt-5".to_owned()],
        },
    };

    Ok(DistilledRevisionWrite {
        manifest,
        manifest_sha256: sha,
        card,
        sanitized_excerpt: format!("Excerpt about {title}"),
        created_at: "2026-12-03T09:00:00Z".to_owned(),
        updated_at: "2026-12-03T09:05:00Z".to_owned(),
    })
}

#[test]
fn searchable_card_lookup_excludes_restricted_or_missing_evidence() -> TestResult {
    let dir = TempDir::new()?;
    let path = dir.path().join("index.sqlite");
    let writer = SqliteIndex::open(&path)?;
    let reader = SqliteIndex::open_readonly(&path)?;
    for (name, rights) in [
        ("nda-evidence", DataRights::ClientNda),
        ("secret-evidence", DataRights::OwnOpen),
    ] {
        let write = sample_write(
            name,
            1,
            DataRights::OwnOpen,
            Sensitivity::Normal,
            "TLS",
            &["tls"],
        )?;
        let id = &write.card.case_id;
        assert_eq!(reader.get_searchable_card_json(id)?, None);
        writer.record_distilled_revision(&write)?;
        assert_eq!(
            reader.get_searchable_card_json(id)?,
            Some(serde_json::to_string(&write.card)?)
        );
        writer.ratchet_classification(id, Classification::new(rights, Sensitivity::Secret))?;
        assert_eq!(reader.get_searchable_card_json(id)?, None);
    }
    Ok(())
}

#[test]
fn restricted_older_revision_vetoes_an_otherwise_searchable_card() -> TestResult {
    let dir = TempDir::new()?;
    let path = dir.path().join("index.sqlite");
    let writer = SqliteIndex::open(&path)?;
    let reader = SqliteIndex::open_readonly(&path)?;
    let db = rusqlite::Connection::open(&path)?;
    for id in ["open-b", "stale", "open-a"] {
        for revision in 1..=2 {
            writer.record_distilled_revision(&sample_write(
                id,
                revision,
                DataRights::OwnOpen,
                Sensitivity::Normal,
                "TLS",
                &["tls"],
            )?)?;
        }
    }
    let id = CaseId::parse("stale")?;
    assert!(reader.get_searchable_card_json(&id)?.is_some());
    for rights in ["own_private", "client_nda"] {
        assert_eq!(
            db.execute(
                "UPDATE revisions SET data_rights = ?1, sensitivity = 'secret' \
                 WHERE case_id = 'stale' AND revision = 1",
                [rights],
            )?,
            1
        );
        assert!(reader.get_card_json(&id)?.is_some());
        assert_eq!(reader.get_searchable_card_json(&id)?, None);
        let cards = reader.list_searchable_cards_json()?;
        assert_eq!(
            cards.iter().map(|(id, _)| id.as_str()).collect::<Vec<_>>(),
            ["open-a", "open-b"]
        );
        for (case_id, json) in cards {
            assert_eq!(reader.get_searchable_card_json(&case_id)?, Some(json));
        }
    }
    Ok(())
}

#[test]
fn index_enforces_fts_exclusion_immutability_ratchet_and_state_machine() -> TestResult {
    let tmp = TempDir::new()?;
    let db_path = tmp.path().join("index.sqlite");
    let idx = SqliteIndex::open(&db_path)?;
    assert!(idx.integrity_check()?);

    let w1 = sample_write(
        "2026-12-03_t3_11111111",
        1,
        DataRights::OwnOpen,
        Sensitivity::Normal,
        "TLS provenance fix",
        &["tls_protocol_error", "tuf_provenance_error"],
    )?;
    let w_nda = sample_write(
        "2026-12-03_t3_22222222",
        1,
        DataRights::ClientNda,
        Sensitivity::Secret,
        "TLS provenance NDA secret",
        &["tls_protocol_error"],
    )?;
    idx.record_distilled_revision(&w1)?;
    idx.record_distilled_revision(&w_nda)?;

    assert!(matches!(
        idx.record_distilled_revision(&w1),
        Err(IndexError::ImmutableRevision(_))
    ));

    let hits = idx.search_fts(&SearchQuery {
        query: "provenance".to_owned(),
        error_tag: Some("tuf_provenance_error".to_owned()),
        limit: 10,
        ..SearchQuery::default()
    })?;
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].case_id.as_str(), "2026-12-03_t3_11111111");

    let cid = CaseId::parse("2026-12-03_t3_11111111")?;
    let rev1 = RevisionNumber::new(1)?;
    let base_guards = TransitionGuards {
        link_confidence: LinkConfidence::Exact,
        restore_verified: false,
        replicated_secondary: false,
        native_delete_supported: false,
    };
    assert!(
        idx.transition_revision_state(&cid, rev1, ArtifactState::RestoredVerified, base_guards)
            .is_err()
    );
    idx.transition_revision_state(&cid, rev1, ArtifactState::UploadedPrimary, base_guards)?;
    assert!(
        idx.transition_revision_state(&cid, rev1, ArtifactState::RestoredVerified, base_guards)
            .is_err()
    );
    idx.transition_revision_state(
        &cid,
        rev1,
        ArtifactState::RestoredVerified,
        TransitionGuards {
            restore_verified: true,
            ..base_guards
        },
    )?;
    idx.record_verification_metadata(
        &cid,
        rev1,
        &SnapshotId::parse("deadbeef01234567")?,
        "2026-12-03T09:10:00Z",
    )?;
    assert_eq!(
        idx.get_revision_state(&cid, rev1)?,
        Some(ArtifactState::RestoredVerified)
    );

    let ratcheted = idx.ratchet_classification(
        &cid,
        Classification::new(DataRights::OwnOpen, Sensitivity::Secret),
    )?;
    assert_eq!(ratcheted.sensitivity(), Sensitivity::Secret);
    let after_ratchet = idx.search_fts(&SearchQuery {
        query: "provenance".to_owned(),
        ..SearchQuery::default()
    })?;
    assert_eq!(after_ratchet.len(), 0);

    let ro = SqliteIndex::open_readonly(&db_path)?;
    assert!(matches!(
        ro.ratchet_classification(&cid, Classification::default()),
        Err(IndexError::ReadOnly)
    ));
    Ok(())
}

#[cfg(target_os = "macos")]
#[test]
fn directory_checks_accept_only_the_system_temp_aliases() -> TestResult {
    use std::path::Path;
    use tv_index::directory::{MissingDirectory, checked_directory};
    for (alias, target) in [("/tmp", "/private/tmp"), ("/var", "/private/var")] {
        assert_eq!(
            checked_directory(Path::new(alias), MissingDirectory::Reject)?,
            Path::new(target)
        );
    }
    let dir = TempDir::new_in("/tmp")?;
    let link = dir.path().join("var");
    std::os::unix::fs::symlink("/private/var", &link)?;
    assert!(checked_directory(&link, MissingDirectory::Allow).is_err());
    Ok(())
}

#[test]
fn concurrent_cache_writers_can_publish_the_same_first_entry() -> TestResult {
    let dir = TempDir::new()?;
    let data = b"concurrent cache entry";
    let cache = SecureCache::new(dir.path().join("cache"), data.len() as u64)?;
    let id = CaseId::parse("concurrent")?;
    let revision = RevisionNumber::new(1)?;
    let rel = SafeRelPath::parse("distilled/card.json")?;
    let digest = Blake3Digest::parse(blake3::hash(data).to_hex().to_string())?;
    let start = std::sync::Barrier::new(8);
    std::thread::scope(|scope| -> TestResult {
        let workers = (0..8)
            .map(|_| {
                scope.spawn(|| {
                    start.wait();
                    cache.write_verified_atomic(&id, revision, &rel, data, Some(&digest), None)
                })
            })
            .collect::<Vec<_>>();
        for worker in workers {
            worker.join().map_err(|_| "cache writer failed")??;
        }
        Ok(())
    })?;
    let read = cache.read_verified(&id, revision, &rel, Some(&digest), None)?;
    assert_eq!(read.as_deref(), Some(data.as_slice()));
    let output = cache.root().join("concurrent/rev-1/distilled");
    assert_eq!(std::fs::read_dir(output)?.count(), 1);
    assert_eq!(
        std::fs::read_dir(cache.root().join("concurrent"))?.count(),
        1
    );
    Ok(())
}

#[test]
fn cache_quota_still_counts_published_files_named_like_temporary_files() -> TestResult {
    let dir = TempDir::new()?;
    let cache = SecureCache::new(dir.path().join("cache"), 1)?;
    let id = CaseId::parse("quota")?;
    let revision = RevisionNumber::new(1)?;
    let rel = SafeRelPath::parse("distilled/.tmp-cache-1-2-3")?;
    let data = b"oversized";
    let digest = Blake3Digest::parse(blake3::hash(data).to_hex().to_string())?;
    let output = cache.write_verified_atomic(&id, revision, &rel, data, Some(&digest), None)?;
    assert!(!output.exists());
    Ok(())
}

#[test]
fn secure_cache_verifies_digests_evicts_lru_and_rejects_symlinks_and_raw() -> TestResult {
    let tmp = TempDir::new()?;
    let cache = SecureCache::new(tmp.path().join("cache"), 120)?;
    let cid = CaseId::parse("2026-12-03_t3_11111111")?;
    let rev = RevisionNumber::new(1)?;

    let raw_rel = SafeRelPath::parse("raw/t3.json")?;
    assert!(
        cache
            .write_verified_atomic(&cid, rev, &raw_rel, b"{}", None, None)
            .is_err()
    );

    let card_rel = SafeRelPath::parse("distilled/card.json")?;
    let data = b"{\"title\":\"hello\"}";
    let b3 = Blake3Digest::parse(blake3::hash(data).to_hex().to_string())?;
    let wrong_b3 = Blake3Digest::parse("0".repeat(64))?;
    assert!(
        cache
            .write_verified_atomic(&cid, rev, &card_rel, data, Some(&wrong_b3), None)
            .is_err()
    );
    assert!(
        cache
            .write_verified_atomic(&cid, rev, &card_rel, data, None, None)
            .is_err()
    );
    cache.write_verified_atomic(&cid, rev, &card_rel, data, Some(&b3), None)?;
    assert!(
        cache
            .read_verified(&cid, rev, &card_rel, None, None)
            .is_err()
    );
    let loaded = cache.read_verified(&cid, rev, &card_rel, Some(&b3), None)?;
    assert_eq!(loaded.as_deref(), Some(data.as_slice()));

    #[cfg(unix)]
    {
        let link_case = CaseId::parse("2026-12-03_t3_99999999")?;
        std::os::unix::fs::symlink(
            tmp.path().join("nonexistent-target"),
            cache.root().join(link_case.as_str()),
        )?;
        let Err(read_err) = cache.read_verified(&link_case, rev, &card_rel, Some(&b3), None) else {
            return Err("symlink read must fail".into());
        };
        assert!(read_err.to_string().contains("symlink"));
        assert!(
            cache
                .write_verified_atomic(&link_case, rev, &card_rel, data, Some(&b3), None)
                .is_err()
        );

        let real_db = tmp.path().join("real.sqlite");
        let _idx = SqliteIndex::open(&real_db)?;
        let link_db = tmp.path().join("link.sqlite");
        std::os::unix::fs::symlink(&real_db, &link_db)?;
        let Err(ro_err) = SqliteIndex::open_readonly(&link_db) else {
            return Err("symlink db must fail".into());
        };
        assert!(ro_err.to_string().contains("symlink"));
    }
    Ok(())
}

#[test]
fn index_filters_error_tag_before_limit_preserves_latest_and_ratchets_all_revisions() -> TestResult
{
    let tmp = TempDir::new()?;
    let idx = SqliteIndex::open(&tmp.path().join("index.sqlite"))?;

    let w_a = sample_write(
        "2026-12-03_t3_aaaa1111",
        1,
        DataRights::OwnOpen,
        Sensitivity::Normal,
        "Timeout timeout timeout without target tag",
        &["other_tag"],
    )?;
    let w_b = sample_write(
        "2026-12-03_t3_bbbb2222",
        1,
        DataRights::OwnOpen,
        Sensitivity::Normal,
        "Timeout with target tag",
        &["tls_protocol_error"],
    )?;
    idx.record_distilled_revision(&w_a)?;
    idx.record_distilled_revision(&w_b)?;

    let hits = idx.search_fts(&SearchQuery {
        query: "timeout".to_owned(),
        error_tag: Some("tls_protocol_error".to_owned()),
        limit: 1,
        ..SearchQuery::default()
    })?;
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].case_id.as_str(), "2026-12-03_t3_bbbb2222");

    let w_c2 = sample_write(
        "2026-12-03_t3_cccc3333",
        2,
        DataRights::OwnOpen,
        Sensitivity::Normal,
        "Rev 2 newer title",
        &[],
    )?;
    let w_c1 = sample_write(
        "2026-12-03_t3_cccc3333",
        1,
        DataRights::OwnOpen,
        Sensitivity::Normal,
        "Rev 1 older title",
        &[],
    )?;
    idx.record_distilled_revision(&w_c2)?;
    idx.record_distilled_revision(&w_c1)?;
    let c_id = CaseId::parse("2026-12-03_t3_cccc3333")?;
    let c_summary = idx.get_case(&c_id)?.ok_or("missing case C")?;
    assert_eq!(c_summary.latest_revision.get(), 2);
    assert_eq!(c_summary.title, "Rev 2 newer title");

    idx.ratchet_classification(
        &c_id,
        Classification::new(DataRights::ClientNda, Sensitivity::Normal),
    )?;
    let rev1 = idx
        .get_revision(&c_id, Some(RevisionNumber::new(1)?))?
        .ok_or("missing rev 1")?;
    let latest = idx.get_revision(&c_id, None)?.ok_or("missing latest")?;
    assert_eq!(rev1.classification.data_rights(), DataRights::ClientNda);
    assert_eq!(rev1.classification.sensitivity(), Sensitivity::Secret);
    assert_eq!(latest.classification.data_rights(), DataRights::ClientNda);
    assert_eq!(latest.classification.sensitivity(), Sensitivity::Secret);
    assert_eq!(idx.list_all_revisions()?.len(), 4);
    Ok(())
}
