use std::collections::BTreeMap;
use std::sync::atomic::Ordering;

use bytes::Bytes;
use tv_spec::{CaseManifest, KeyDomain, RevisionNumber, SafeRelPath};
use tv_vault::{
    AgeSanitizedKeyRing, LocalFsVault, OpenDalVault, ReplicationOutcome, SanitizedKeyRing,
    SanitizedVaultReader, VaultBackend, VaultError, VaultMeta, blake3_of,
    replicate_revision_opaque,
};

use super::{TestResult, observed::Observed, split_key_manifest, vault_meta};

struct Seed {
    primary: Observed,
    keys: AgeSanitizedKeyRing,
    meta: VaultMeta,
    manifest: CaseManifest,
    encrypted: Bytes,
}

impl Seed {
    async fn new() -> Result<Self, Box<dyn std::error::Error>> {
        let primary = Observed::new("primary")?;
        let keys = AgeSanitizedKeyRing::generate();
        let meta = VaultMeta {
            sanitized_recipient: keys.recipient_string(),
            ..vault_meta("source")
        };
        primary.put_vault_meta(&meta).await?;
        let content = Bytes::from_static(b"content");
        let files = BTreeMap::from([
            (SafeRelPath::parse("raw/source")?, content.clone()),
            (SafeRelPath::parse("distilled/view")?, content.clone()),
            (SafeRelPath::parse("sanitized/view")?, content.clone()),
        ]);
        let manifest = split_key_manifest(&files)?;
        let encrypted = keys.encrypt_sanitized(&serde_json::to_vec(&manifest)?)?;
        let digest = blake3_of(&content)?;
        for (domain, blob) in [
            (KeyDomain::Raw, Bytes::from_static(b"opaque-raw")),
            (
                KeyDomain::Sanitized,
                Bytes::from_static(b"opaque-sanitized"),
            ),
        ] {
            primary.put_object(domain, &digest, blob).await?;
        }
        primary
            .put_ref(manifest.case_id(), manifest.revision(), encrypted.clone())
            .await?;
        Ok(Self {
            primary,
            keys,
            meta,
            manifest,
            encrypted,
        })
    }

    async fn replicate(
        &self,
        secondary: &impl VaultBackend,
    ) -> Result<ReplicationOutcome, VaultError> {
        replicate_revision_opaque(
            &self.primary,
            secondary,
            &self.keys,
            self.manifest.case_id(),
            self.manifest.revision(),
            "  replica\t",
        )
        .await
    }
}

#[tokio::test]
async fn verifies_new_and_existing_ciphertext_once_per_unique_domain_and_digest() -> TestResult {
    let source = Seed::new().await?;
    let secondary = Observed::new("replica")?;
    for (attempt, expected_writes) in [(1, 2), (2, 0)] {
        let ReplicationOutcome { report, proof } = source.replicate(&secondary).await?;
        assert_eq!(report.replicated_objects, expected_writes);
        assert_eq!(report.deduplicated_objects, 3 - expected_writes);
        assert_eq!(report.verified_objects, 3);
        assert_eq!(proof.case_id(), source.manifest.case_id());
        assert_eq!(proof.revision(), source.manifest.revision());
        assert_eq!(proof.primary_backend_id(), "primary");
        assert_eq!(proof.secondary_backend_id(), "replica");
        assert_eq!(proof.verified_objects(), report.verified_objects);
        assert_eq!(source.primary.object_reads(), 2);
        assert_eq!(secondary.object_reads(), 2);
        assert_eq!(secondary.writes.load(Ordering::SeqCst), 2);
        assert_eq!(secondary.ref_reads.load(Ordering::SeqCst), attempt);
        assert_eq!(secondary.get_vault_meta().await?, source.meta);
    }
    let copied = secondary
        .store
        .get_ref(source.manifest.case_id(), source.manifest.revision())
        .await?;
    assert_eq!(copied, source.encrypted);
    let digest = blake3_of(b"content")?;
    let raw = secondary.store.get_object(KeyDomain::Raw, &digest).await?;
    assert_eq!(raw.as_ref(), b"opaque-raw");
    for (corrupted, reads) in [
        (b"too-long-for-the-object".as_slice(), 2),
        (b"opaque-rAw", 3),
    ] {
        secondary
            .store
            .put_object(KeyDomain::Raw, &digest, Bytes::from_static(corrupted))
            .await?;
        let result = source.replicate(&secondary).await?;
        assert_eq!(result.report.replicated_objects, 1);
        assert_eq!(secondary.object_reads(), reads);
        assert_eq!(
            secondary.store.get_object(KeyDomain::Raw, &digest).await?,
            raw
        );
    }
    Ok(())
}

#[tokio::test]
async fn secondary_corruption_cannot_yield_a_proof_or_publish_unverified_objects() -> TestResult {
    let source = Seed::new().await?;
    let mut secondary = Observed::new("replica")?;
    secondary.corrupt_object = true;
    assert!(matches!(
        source.replicate(&secondary).await,
        Err(VaultError::IntegrityMismatch { .. })
    ));
    assert_eq!(secondary.ref_writes.load(Ordering::SeqCst), 0);
    secondary.corrupt_object = false;
    secondary.corrupt_ref = true;
    assert!(matches!(
        source.replicate(&secondary).await,
        Err(VaultError::IntegrityMismatch { .. })
    ));
    assert_eq!(secondary.ref_writes.load(Ordering::SeqCst), 1);
    Ok(())
}

#[tokio::test]
async fn metadata_and_key_disagreements_stop_before_ciphertext_copy() -> TestResult {
    let source = Seed::new().await?;
    let secondary = Observed::new("replica")?;
    let other = AgeSanitizedKeyRing::generate();
    let wrong = replicate_revision_opaque(
        &source.primary,
        &secondary,
        &other,
        source.manifest.case_id(),
        source.manifest.revision(),
        "replica",
    )
    .await;
    assert!(matches!(wrong, Err(VaultError::Conflict(_))));
    assert_eq!(source.primary.ref_reads.load(Ordering::SeqCst), 0);
    assert!(matches!(
        secondary.get_vault_meta().await,
        Err(VaultError::NotFound(_))
    ));
    let mut different = source.meta.clone();
    different.raw_recipient = "different".into();
    secondary.put_vault_meta(&different).await?;
    assert!(matches!(
        source.replicate(&secondary).await,
        Err(VaultError::Conflict(_))
    ));
    assert_eq!(secondary.get_vault_meta().await?, different);
    for raw in ["", "  ", " raw", "raw ", &source.meta.sanitized_recipient] {
        let mut invalid = source.meta.clone();
        invalid.raw_recipient = raw.to_owned();
        source.primary.put_vault_meta(&invalid).await?;
        assert!(source.replicate(&secondary).await.is_err());
    }
    assert_eq!(source.primary.object_reads(), 0);
    assert_eq!(secondary.writes.load(Ordering::SeqCst), 0);
    Ok(())
}

#[tokio::test]
async fn wrong_revision_bad_digest_sets_or_unknown_domain_leave_an_empty_secondary() -> TestResult {
    let source = Seed::new().await?;
    let secondary = Observed::new("replica")?;
    let id = source.manifest.case_id();
    let rev = source.manifest.revision();
    for (field, value) in [
        ("case_id", serde_json::json!("2026-12-03_t3_10483c2f")),
        ("revision", serde_json::json!(2)),
        ("files_sha256", serde_json::json!({})),
        ("files_blake3", serde_json::json!({})),
        ("schema_version", serde_json::json!("")),
    ] {
        let mut invalid = serde_json::to_value(&source.manifest)?;
        invalid[field] = value;
        let encrypted = source
            .keys
            .encrypt_sanitized(&serde_json::to_vec(&invalid)?)?;
        source.primary.put_ref(id, rev, encrypted).await?;
        assert!(source.replicate(&secondary).await.is_err(), "{field}");
    }
    let mut invalid = serde_json::to_value(&source.manifest)?;
    for field in ["files_sha256", "files_blake3"] {
        invalid[field]["unknown/data"] = serde_json::json!("1".repeat(64));
    }
    let encrypted = source
        .keys
        .encrypt_sanitized(&serde_json::to_vec(&invalid)?)?;
    source.primary.put_ref(id, rev, encrypted).await?;
    assert!(source.replicate(&secondary).await.is_err());
    assert!(matches!(
        secondary.get_vault_meta().await,
        Err(VaultError::NotFound(_))
    ));
    assert_eq!(secondary.ref_writes.load(Ordering::SeqCst), 0);
    Ok(())
}

#[tokio::test]
async fn missing_or_empty_primary_data_cannot_be_committed() -> TestResult {
    let source = Seed::new().await?;
    let secondary = Observed::new("replica")?;
    let digest = blake3_of(b"content")?;
    source
        .primary
        .put_object(KeyDomain::Raw, &digest, Bytes::new())
        .await?;
    assert!(source.replicate(&secondary).await.is_err());
    source
        .primary
        .put_ref(
            source.manifest.case_id(),
            source.manifest.revision(),
            Bytes::new(),
        )
        .await?;
    assert!(source.replicate(&secondary).await.is_err());
    assert_eq!(secondary.ref_writes.load(Ordering::SeqCst), 0);
    Ok(())
}

#[tokio::test]
async fn invalid_backend_ids_and_overlapping_local_roots_are_not_replicas() -> TestResult {
    let source = Seed::new().await?;
    let secondary = OpenDalVault::memory("secondary")?;
    let id = source.manifest.case_id();
    let rev = RevisionNumber::new(1)?;
    for backend in ["", " ", " primary "] {
        assert!(
            replicate_revision_opaque(&source.primary, &secondary, &source.keys, id, rev, backend)
                .await
                .is_err()
        );
    }
    assert!(source.replicate(&source.primary).await.is_err());
    let tmp = tempfile::TempDir::new()?;
    let root = LocalFsVault::open_or_create(tmp.path())?;
    for dir in [tmp.path().join("."), tmp.path().join("inside")] {
        let replica = OpenDalVault::fs("replica", dir)?;
        let result =
            replicate_revision_opaque(&root, &replica, &source.keys, id, rev, "replica").await;
        assert!(matches!(result, Err(VaultError::Conflict(_))));
    }
    Ok(())
}

#[tokio::test]
async fn aliasing_the_primary_under_another_id_cannot_produce_a_proof() -> TestResult {
    let source = Seed::new().await?;
    let primary = &source.primary.store;
    let alias = primary.clone();
    let result = replicate_revision_opaque(
        primary,
        &alias,
        &source.keys,
        source.manifest.case_id(),
        source.manifest.revision(),
        "alias",
    )
    .await;
    assert!(matches!(result, Err(VaultError::Conflict(_))));
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn racing_replications_keep_metadata_and_ref_from_the_same_vault() -> TestResult {
    use std::sync::Arc;
    use tokio::sync::Barrier;
    use tokio::task::JoinSet;

    let destination = OpenDalVault::memory("replica")?;
    let barrier = Arc::new(Barrier::new(2));
    let mut tasks = JoinSet::new();
    for _ in 0..2 {
        let source = Seed::new().await?;
        let start = Arc::clone(&barrier);
        let remote = destination.clone();
        tasks.spawn(async move {
            start.wait().await;
            let outcome = source.replicate(&remote).await;
            (source, outcome)
        });
    }
    let mut winner = None;
    while let Some(task) = tasks.join_next().await {
        let (source, outcome) = task?;
        match outcome {
            Ok(_) => assert!(winner.replace(source).is_none()),
            Err(VaultError::Conflict(_)) => {}
            Err(e) => return Err(e.into()),
        }
    }
    let source = winner.ok_or("no replication succeeded")?;
    assert_eq!(destination.get_vault_meta().await?, source.meta);
    assert_eq!(
        destination
            .get_ref(source.manifest.case_id(), source.manifest.revision())
            .await?,
        source.encrypted
    );
    Ok(())
}
