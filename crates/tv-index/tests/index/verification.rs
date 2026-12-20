use std::collections::BTreeMap;

use rusqlite::Connection;
use tempfile::TempDir;
use tv_index::{IndexError, IndexReader, IndexWriter, SqliteIndex};
use tv_spec::{
    ArtifactState, Blake3Digest, CaseId, CaseManifest, CaseManifestInit, DataRights,
    LinkConfidence, ManifestArtifactEntry, RevisionNumber, SafeRelPath, Sensitivity, SnapshotId,
    TransitionGuards,
};

use super::{TestResult, sample_write};

const GUARDS: TransitionGuards = TransitionGuards {
    link_confidence: LinkConfidence::Exact,
    restore_verified: true,
    replicated_secondary: true,
    native_delete_supported: true,
};

fn insert(index: &SqliteIndex, id: &CaseId, rev: u32) -> TestResult {
    let mut write = sample_write(
        id.as_str(),
        rev,
        DataRights::OwnPrivate,
        Sensitivity::Normal,
        "verification",
        &[],
    )?;
    let mut init: CaseManifestInit =
        serde_json::from_value(serde_json::to_value(&write.manifest)?)?;
    init.artifacts.push(ManifestArtifactEntry {
        artifact_id: "artifact".into(),
        source: "t3".into(),
        storage_kind: "file".into(),
        source_path: "file.json".into(),
        raw_sha256: write.manifest_sha256.clone(),
        size_bytes: 123,
    });
    write.manifest = CaseManifest::new(init)?;
    index.record_distilled_revision(&write)?;
    Ok(())
}

#[test]
fn verification_commits_objects_both_transitions_artifacts_and_metadata_together() -> TestResult {
    let dir = TempDir::new()?;
    let path = dir.path().join("index.sqlite");
    let writer = SqliteIndex::open(&path)?;
    let reader = SqliteIndex::open_readonly(&path)?;
    let id = CaseId::parse("atomic")?;
    let rev = RevisionNumber::new(1)?;
    insert(&writer, &id, rev.get())?;
    let db = Connection::open(&path)?;
    db.execute_batch(
        "CREATE TABLE history(state TEXT);
         CREATE TRIGGER history AFTER UPDATE OF state ON revisions
         BEGIN INSERT INTO history VALUES(NEW.state); END;
         CREATE TRIGGER fault BEFORE UPDATE OF snapshot_id ON revisions
         BEGIN SELECT RAISE(ABORT, 'metadata fault'); END;",
    )?;
    let snapshot = SnapshotId::parse("1234abcd")?;
    let when = "2026-12-20T12:00:00Z";
    let objects = BTreeMap::from([(
        SafeRelPath::parse("sanitized/events")?,
        Blake3Digest::parse("a".repeat(64))?,
    )]);
    let complete = |index: &SqliteIndex| {
        index.complete_primary_verification(&id, rev, &objects, &snapshot, when)
    };
    let initial = reader.get_revision(&id, None)?.ok_or("missing revision")?;
    let artifacts = reader.list_artifacts(&id, rev)?;
    assert_eq!(artifacts.len(), 1);
    assert_eq!(artifacts[0].state, ArtifactState::Distilled);
    assert!(matches!(complete(&reader), Err(IndexError::ReadOnly)));
    assert!(
        matches!(complete(&writer), Err(IndexError::Storage(message)) if message.contains("metadata fault"))
    );
    assert_eq!(reader.get_revision(&id, None)?.as_ref(), Some(&initial));
    assert_eq!(reader.list_artifacts(&id, rev)?, artifacts);
    assert_eq!(
        reader
            .get_case(&id)?
            .ok_or("missing case")?
            .latest_verified_revision,
        None
    );
    db.execute_batch("DROP TRIGGER fault")?;
    complete(&writer)?;
    complete(&writer)?;
    let states = db
        .prepare("SELECT state FROM history ORDER BY rowid")?
        .query_map([], |row| row.get::<_, String>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(states, ["uploaded_primary", "restored_verified"]);
    let record = reader.get_revision(&id, None)?.ok_or("missing revision")?;
    assert_eq!(record.state, ArtifactState::RestoredVerified);
    assert_eq!(record.sanitized_objects, objects);
    assert_eq!(record.verified_at.as_deref(), Some(when));
    assert_eq!(record.snapshot_id, Some(snapshot));
    let case = reader.get_case(&id)?.ok_or("missing case")?;
    assert_eq!(case.state, record.state);
    assert_eq!(case.latest_verified_revision, Some(1));
    assert_eq!(reader.list_artifacts(&id, rev)?[0].state, record.state);
    assert_eq!(reader.stats()?.verified_revisions, 1);
    Ok(())
}

#[test]
fn older_verification_does_not_replace_newer_verified_or_latest_distilled_revision() -> TestResult {
    let dir = TempDir::new()?;
    let path = dir.path().join("index.sqlite");
    let index = SqliteIndex::open(&path)?;
    let id = CaseId::parse("latest")?;
    let first = RevisionNumber::new(1)?;
    let second = RevisionNumber::new(2)?;
    for rev in 1..=2 {
        insert(&index, &id, rev)?;
    }
    let snapshot = SnapshotId::parse("0123abcd")?;
    let objects = BTreeMap::new();
    let complete =
        |rev| index.complete_primary_verification(&id, rev, &objects, &snapshot, "verified");
    let current = || {
        index
            .get_case(&id)?
            .ok_or_else(|| IndexError::NotFound(id.to_string()))
    };
    index.transition_revision_state(&id, second, ArtifactState::UploadedPrimary, GUARDS)?;
    assert_eq!(current()?.latest_verified_revision, None);
    index.transition_revision_state(&id, second, ArtifactState::RestoredVerified, GUARDS)?;
    assert_eq!(current()?.latest_verified_revision, Some(2));
    index.transition_revision_state(&id, second, ArtifactState::ReplicatedSecondary, GUARDS)?;
    complete(second)?;
    assert_eq!(current()?.state, ArtifactState::ReplicatedSecondary);
    insert(&index, &id, 3)?;
    index.transition_revision_state(&id, first, ArtifactState::UploadedPrimary, GUARDS)?;
    complete(first)?;
    assert_eq!(current()?.latest_verified_revision, Some(2));
    assert_eq!(current()?.state, ArtifactState::Distilled);
    assert_eq!(current()?.latest_revision.get(), 3);
    assert_eq!(
        index
            .get_revision(&id, Some(first))?
            .ok_or("missing first")?
            .state,
        ArtifactState::RestoredVerified
    );
    index.transition_revision_state(&id, second, ArtifactState::CleanupEligible, GUARDS)?;
    assert!(matches!(complete(second), Err(IndexError::Spec(_))));
    assert_eq!(
        index.get_revision_state(&id, second)?,
        Some(ArtifactState::CleanupEligible)
    );
    assert!(matches!(
        complete(RevisionNumber::new(4)?),
        Err(IndexError::NotFound(_))
    ));
    Ok(())
}

#[test]
fn verification_cannot_publish_raw_object_paths() -> TestResult {
    let dir = TempDir::new()?;
    let index = SqliteIndex::open(&dir.path().join("index.sqlite"))?;
    let id = CaseId::parse("paths")?;
    let rev = RevisionNumber::new(1)?;
    insert(&index, &id, 1)?;
    let initial = index.get_revision(&id, None)?;
    let objects = BTreeMap::from([(
        SafeRelPath::parse("raw/archive")?,
        Blake3Digest::parse("0".repeat(64))?,
    )]);
    let snapshot = SnapshotId::parse("1234abcd")?;
    assert!(
        index
            .complete_primary_verification(&id, rev, &objects, &snapshot, "verified")
            .is_err()
    );
    assert!(index.update_sanitized_objects(&id, rev, &objects).is_err());
    assert_eq!(index.get_revision(&id, None)?, initial);
    Ok(())
}
