use std::fs;
#[cfg(unix)]
use std::os::unix::fs::{PermissionsExt, symlink};
#[cfg(unix)]
use std::path::Path;

use bytes::Bytes;
use tempfile::TempDir;
use tv_spec::{CaseId, KeyDomain, RevisionNumber};
#[cfg(unix)]
use tv_vault::BackendHealthStatus;
use tv_vault::{
    LocalFsVault, OpenDalVault, SanitizedVaultReader, VaultBackend, VaultError, VaultMeta,
    blake3_of, object_rel_path, proof_rel_path, ref_rel_path,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[cfg(unix)]
fn mode(path: &Path) -> std::io::Result<u32> {
    Ok(path.symlink_metadata()?.permissions().mode() & 0o7777)
}

#[cfg(unix)]
fn make_public(path: &Path) -> std::io::Result<()> {
    fs::set_permissions(path, fs::Permissions::from_mode(0o755))
}

#[cfg(unix)]
#[test]
fn legacy_constructors_tighten_existing_roots_without_following_terminal_links() -> TestResult {
    let dir = TempDir::new()?;
    let root = dir.path().join("vault");
    fs::create_dir(&root)?;
    make_public(&root)?;
    OpenDalVault::fs_existing("read-only", &root)?;
    assert_eq!(mode(&root)?, 0o700);
    assert!(!root.join(".tmp").exists());
    make_public(&root)?;
    OpenDalVault::fs("primary", root.clone())?;
    assert_eq!(mode(&root)?, 0o700);

    let link = dir.path().join("link");
    symlink(&root, &link)?;
    for invalid in [link.clone(), link.join(".")] {
        assert!(OpenDalVault::fs_existing("read-only", &invalid).is_err());
        assert!(OpenDalVault::fs("primary", invalid).is_err());
    }
    Ok(())
}

fn meta() -> VaultMeta {
    VaultMeta {
        format_version: "0.2".into(),
        hash_algorithm: "blake3".into(),
        raw_recipient: "first".into(),
        sanitized_recipient: "second".into(),
    }
}

#[cfg(unix)]
#[tokio::test]
async fn existing_defers_all_directory_creation_and_checks_each_parent() -> TestResult {
    let dir = TempDir::new()?;
    let root = dir.path().join("vault");
    assert!(matches!(
        LocalFsVault::open_existing(&root),
        Err(VaultError::NotFound(_))
    ));
    assert!(!root.exists());
    fs::create_dir(&root)?;
    make_public(&root)?;
    let vault = LocalFsVault::open_existing(&root)?;
    assert_eq!(mode(&root)?, 0o700);
    let digest = blake3_of(b"payload")?;
    assert!(vault.head_sanitized_object(&digest).await?.is_none());
    assert!(matches!(
        vault.get_sanitized_object(&digest).await,
        Err(VaultError::NotFound(_))
    ));
    assert_eq!(vault.list_refs(None).await?, Vec::new());
    let health = vault.health_check().await?;
    assert!(health.reachable);
    assert_eq!(health.status, BackendHealthStatus::Uninitialized);
    assert_eq!(fs::read_dir(&root)?.count(), 0);

    let domain = KeyDomain::Sanitized;
    let path = root.join(object_rel_path(domain, &digest));
    let parent = path.parent().ok_or("missing object parent")?;
    fs::create_dir_all(parent)?;
    for directory in parent.ancestors().take(4) {
        make_public(directory)?;
    }
    let bytes = Bytes::from_static(b"ciphertext");
    vault.put_object(domain, &digest, bytes.clone()).await?;
    assert_eq!(vault.get_sanitized_object(&digest).await?, bytes);
    assert_eq!(
        vault.head_sanitized_object(&digest).await?,
        Some(bytes.len() as u64)
    );
    for directory in parent.ancestors().take(4) {
        assert_eq!(mode(directory)?, 0o700);
    }
    assert_eq!(mode(&path)?, 0o600);
    assert_eq!(mode(&root.join(".tmp"))?, 0o700);
    assert_eq!(fs::read_dir(root.join(".tmp"))?.count(), 0);
    make_public(parent)?;
    vault.get_sanitized_object(&digest).await?;
    assert_eq!(mode(parent)?, 0o700);
    Ok(())
}

#[tokio::test]
async fn noclobber_is_idempotent_for_objects_refs_and_structured_meta() -> TestResult {
    let dir = TempDir::new()?;
    let vault = LocalFsVault::open_or_create(dir.path())?.with_noclobber_writes(true);
    let id = CaseId::parse("test-case")?;
    let rev = RevisionNumber::new(1)?;
    let domain = KeyDomain::Raw;
    let digest = blake3_of(b"raw data")?;
    let first = Bytes::from_static(b"original");
    let other = Bytes::from_static(b"different");
    let meta = meta();
    let compact = serde_json::to_vec(&meta)?;
    fs::write(dir.path().join("vault.meta.json"), &compact)?;
    for _ in 0..2 {
        vault.put_vault_meta(&meta).await?;
        vault.put_object(domain, &digest, first.clone()).await?;
        vault.put_ref(&id, rev, first.clone()).await?;
    }
    let conflicting = VaultMeta {
        raw_recipient: "other".into(),
        ..meta.clone()
    };
    assert!(matches!(
        vault.put_vault_meta(&conflicting).await,
        Err(VaultError::Conflict(_))
    ));
    assert!(matches!(
        vault.put_object(domain, &digest, other.clone()).await,
        Err(VaultError::Conflict(_))
    ));
    assert!(matches!(
        vault.put_ref(&id, rev, other.clone()).await,
        Err(VaultError::Conflict(_))
    ));
    assert_eq!(vault.get_object(domain, &digest).await?, first);
    assert_eq!(vault.get_ref(&id, rev).await?, first);
    assert_eq!(fs::read(dir.path().join("vault.meta.json"))?, compact);
    vault.put_proof(&id, rev, first).await?;
    vault.put_proof(&id, rev, other.clone()).await?;
    assert_eq!(
        fs::read(tv_spec::join_rel_components(
            dir.path(),
            &proof_rel_path(&id, rev)
        ))?,
        other
    );
    #[cfg(unix)]
    for rel in [ref_rel_path(&id, rev), proof_rel_path(&id, rev)] {
        assert_eq!(mode(&dir.path().join(rel))?, 0o600);
    }
    #[cfg(not(unix))]
    let _ = ref_rel_path(&id, rev);
    let mutable = vault.with_noclobber_writes(false);
    assert!(matches!(
        mutable.put_vault_meta(&conflicting).await,
        Err(VaultError::Conflict(_))
    ));
    mutable.put_ref(&id, rev, other.clone()).await?;
    mutable.put_object(domain, &digest, other.clone()).await?;
    assert_eq!(mutable.get_ref(&id, rev).await?, other);
    assert_eq!(mutable.get_object(domain, &digest).await?, other);
    assert_eq!(fs::read_dir(dir.path().join(".tmp"))?.count(), 0);
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn hardlinks_cannot_be_read_listed_or_overwritten() -> TestResult {
    let dir = TempDir::new()?;
    let vault = LocalFsVault::open_or_create(dir.path())?;
    let domain = KeyDomain::Raw;
    let digest = blake3_of(b"data")?;
    let id = CaseId::parse("linked")?;
    let rev = RevisionNumber::new(8)?;
    let bytes = Bytes::from_static(b"secret");
    vault.put_object(domain, &digest, bytes.clone()).await?;
    vault.put_ref(&id, rev, bytes.clone()).await?;
    vault.put_vault_meta(&meta()).await?;
    for (n, rel) in [
        object_rel_path(domain, &digest),
        ref_rel_path(&id, rev),
        "vault.meta.json".into(),
    ]
    .iter()
    .enumerate()
    {
        fs::hard_link(dir.path().join(rel), dir.path().join(format!("extra-{n}")))?;
    }
    assert!(vault.get_object(domain, &digest).await.is_err());
    assert!(vault.head_object(domain, &digest).await.is_err());
    assert!(
        vault
            .put_object(domain, &digest, bytes.clone())
            .await
            .is_err()
    );
    assert!(vault.get_ref(&id, rev).await.is_err());
    assert!(vault.put_ref(&id, rev, bytes).await.is_err());
    assert!(vault.list_refs(None).await.is_err());
    assert!(vault.get_vault_meta().await.is_err());
    assert!(vault.put_vault_meta(&meta()).await.is_err());
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn root_normalization_and_active_symlink_checks_keep_writes_inside_the_vault() -> TestResult {
    let dir = TempDir::new()?;
    let outside = TempDir::new()?;
    let alias = dir.path().join("alias");
    symlink(outside.path(), &alias)?;
    for path in [alias.clone(), alias.join("."), alias.join("../escape")] {
        assert!(LocalFsVault::open_existing(&path).is_err());
        assert!(LocalFsVault::open_or_create(&path).is_err());
    }
    let root = alias.join("nested/vault");
    let vault = LocalFsVault::open_or_create(&root)?;
    assert_eq!(
        vault.root(),
        outside.path().canonicalize()?.join("nested/vault")
    );
    let id = CaseId::parse("redirect")?;
    let rev = RevisionNumber::new(2)?;
    let data = Bytes::from_static(b"data");
    let rel = ref_rel_path(&id, rev);
    let external = dir.path().join("out");
    fs::create_dir(&external)?;
    for sub in ["refs", "refs/redirect", &rel, ".tmp"] {
        let target = root.join(sub);
        if target.exists() {
            fs::rename(&target, root.join("original-staging"))?;
        }
        let dest = if sub == rel {
            external.join("secret")
        } else {
            external.clone()
        };
        symlink(dest, &target)?;
        if sub != ".tmp" {
            assert!(matches!(
                vault.get_ref(&id, rev).await,
                Err(VaultError::Backend(_))
            ));
            assert!(vault.list_refs(None).await.is_err());
        }
        assert!(vault.put_ref(&id, rev, data.clone()).await.is_err());
        assert_eq!(fs::read_dir(&external)?.count(), 0);
        fs::remove_file(&target)?;
        if sub.starts_with("refs") && sub != rel {
            fs::create_dir(&target)?;
        }
    }
    fs::rename(&root, alias.join("nested/old"))?;
    symlink(&external, &root)?;
    assert!(vault.put_vault_meta(&meta()).await.is_err());
    assert!(vault.get_vault_meta().await.is_err());
    assert_eq!(fs::read_dir(&external)?.count(), 0);
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn cloned_deferred_writer_revalidates_its_staging_directory() -> TestResult {
    let dir = TempDir::new()?;
    let external = TempDir::new()?;
    let vault = OpenDalVault::fs_existing("legacy", dir.path())?;
    let clone = vault.clone();
    vault.put_vault_meta_if_absent(&meta()).await?;
    fs::rename(dir.path().join(".tmp"), dir.path().join("previous"))?;
    symlink(external.path(), dir.path().join(".tmp"))?;
    assert!(clone.put_vault_meta(&meta()).await.is_err());
    assert_eq!(fs::read_dir(external.path())?.count(), 0);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn competing_writers_keep_one_metadata_and_one_ref_and_clean_staging() -> TestResult {
    use std::sync::Arc;
    use tokio::sync::Barrier;
    use tokio::task::JoinSet;

    let dir = TempDir::new()?;
    let vault = LocalFsVault::open_existing(dir.path())?.with_noclobber_writes(true);
    let id = CaseId::parse("race")?;
    let rev = RevisionNumber::new(1)?;
    let start = Arc::new(Barrier::new(12));
    let mut tasks = JoinSet::new();
    for index in 0..12 {
        let start = Arc::clone(&start);
        let id = id.clone();
        let writer = vault.clone();
        tasks.spawn(async move {
            let metadata = VaultMeta {
                raw_recipient: format!("recipient-{index}"),
                ..meta()
            };
            let ref_bytes = Bytes::from(format!("ref-{index}"));
            start.wait().await;
            let created = writer.put_vault_meta(&metadata).await;
            let published = writer.put_ref(&id, rev, ref_bytes.clone()).await;
            (metadata, created, ref_bytes, published)
        });
    }
    let mut winner = None;
    let mut published = None;
    while let Some(task) = tasks.join_next().await {
        let (candidate, result, data, ref_result) = task?;
        match result {
            Ok(()) => assert!(winner.replace(candidate).is_none()),
            Err(VaultError::Conflict(_)) => {}
            Err(e) => return Err(e.into()),
        }
        match ref_result {
            Ok(()) => assert!(published.replace(data).is_none()),
            Err(VaultError::Conflict(_)) => {}
            Err(e) => return Err(e.into()),
        }
    }
    assert_eq!(Some(vault.get_vault_meta().await?), winner);
    assert_eq!(Some(vault.get_ref(&id, rev).await?), published);
    assert_eq!(fs::read_dir(dir.path().join(".tmp"))?.count(), 0);
    Ok(())
}

#[tokio::test]
async fn oversized_entries_are_rejected_before_allocation_and_head_remains_usable() -> TestResult {
    let dir = TempDir::new()?;
    let vault = LocalFsVault::open_or_create(dir.path())?;
    let domain = KeyDomain::Raw;
    let digest = blake3_of(b"payload")?;
    vault
        .put_object(domain, &digest, Bytes::from_static(b"content"))
        .await?;
    let object = dir.path().join(object_rel_path(domain, &digest));
    let size = 256 * 1024 * 1024 + 1;
    fs::File::create(object)?.set_len(size)?;
    assert_eq!(vault.head_object(domain, &digest).await?, Some(size));
    assert!(matches!(
        vault.get_object(domain, &digest).await,
        Err(VaultError::Backend(_))
    ));
    fs::File::create(dir.path().join("vault.meta.json"))?.set_len(1024 * 1024 + 1)?;
    assert!(matches!(
        vault.get_vault_meta().await,
        Err(VaultError::Backend(_))
    ));
    Ok(())
}

#[tokio::test]
async fn noclobber_compares_the_last_byte_of_a_partial_block() -> TestResult {
    let dir = TempDir::new()?;
    let vault = LocalFsVault::open_or_create(dir.path())?.with_noclobber_writes(true);
    let digest = blake3_of(b"chunked data")?;
    let domain = KeyDomain::Sanitized;
    let original = Bytes::from(vec![33; 128 * 1024 + 17]);
    vault.put_object(domain, &digest, original.clone()).await?;
    vault.put_object(domain, &digest, original.clone()).await?;
    let mut changed = original.to_vec();
    let last = changed.last_mut().ok_or("missing last byte")?;
    *last = 34;
    assert!(matches!(
        vault.put_object(domain, &digest, changed.into()).await,
        Err(VaultError::Conflict(_))
    ));
    assert_eq!(vault.get_object(domain, &digest).await?, original);
    assert_eq!(fs::read_dir(dir.path().join(".tmp"))?.count(), 0);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn concurrent_writes_and_reads_never_hit_transient_swap_or_hardlink_error() -> TestResult {
    use std::sync::Arc;
    use tokio::sync::Barrier;
    use tokio::task::JoinSet;

    let dir = TempDir::new()?;
    for noclobber in [false, true] {
        let sub = dir
            .path()
            .join(if noclobber { "noclobber" } else { "replace" });
        let vault = LocalFsVault::open_or_create(&sub)?.with_noclobber_writes(noclobber);
        let domain = KeyDomain::Sanitized;
        let payload_a = Bytes::from_static(b"concurrent-vault-ciphertext");
        let payload_b = Bytes::from_static(b"concurrent-vault-ciphertext-longer-replacement");
        for round in 0..80_u32 {
            let digest = blake3_of(&round.to_le_bytes())?;
            let start = Arc::new(Barrier::new(6));
            let mut tasks = JoinSet::new();
            for task_id in 0..6_u32 {
                let start = Arc::clone(&start);
                let vault = vault.clone();
                let digest = digest.clone();
                let payload_a = payload_a.clone();
                let payload_b = payload_b.clone();
                tasks.spawn(async move {
                    start.wait().await;
                    if task_id < 3 {
                        let data = if !noclobber && task_id % 2 == 1 {
                            payload_b
                        } else {
                            payload_a
                        };
                        vault.put_object(domain, &digest, data).await
                    } else {
                        for _ in 0..8 {
                            let _ = vault.head_sanitized_object(&digest).await?;
                            match vault.get_sanitized_object(&digest).await {
                                Ok(bytes) => {
                                    assert!(
                                        bytes == payload_a || (!noclobber && bytes == payload_b)
                                    );
                                }
                                Err(VaultError::NotFound(_)) => {}
                                Err(other) => return Err(other),
                            }
                        }
                        Ok(())
                    }
                });
            }
            while let Some(res) = tasks.join_next().await {
                res??;
            }
        }
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn legacy_opendal_fs_concurrent_writes_and_reads_stay_synchronized() -> TestResult {
    use std::sync::Arc;
    use tokio::sync::Barrier;
    use tokio::task::JoinSet;

    let dir = TempDir::new()?;
    let vault = OpenDalVault::fs("legacy", dir.path().to_path_buf())?;
    let domain = KeyDomain::Sanitized;
    let payload_a = Bytes::from_static(b"legacy-v1");
    let payload_b = Bytes::from_static(b"legacy-v2-longer-bytes");
    for round in 0..60_u32 {
        let digest = blake3_of(&round.to_le_bytes())?;
        let start = Arc::new(Barrier::new(6));
        let mut tasks = JoinSet::new();
        for task_id in 0..6_u32 {
            let start = Arc::clone(&start);
            let vault = vault.clone();
            let digest = digest.clone();
            let payload_a = payload_a.clone();
            let payload_b = payload_b.clone();
            tasks.spawn(async move {
                start.wait().await;
                if task_id < 3 {
                    let data = if task_id % 2 == 1 {
                        payload_b
                    } else {
                        payload_a
                    };
                    vault.put_object(domain, &digest, data).await
                } else {
                    for _ in 0..8 {
                        let _ = vault.head_sanitized_object(&digest).await?;
                        match vault.get_sanitized_object(&digest).await {
                            Ok(bytes) => assert!(bytes == payload_a || bytes == payload_b),
                            Err(VaultError::NotFound(_)) => {}
                            Err(other) => return Err(other),
                        }
                    }
                    Ok(())
                }
            });
        }
        while let Some(res) = tasks.join_next().await {
            res??;
        }
    }
    Ok(())
}

#[tokio::test]
async fn legacy_fs_writes_reject_empty_payloads_and_oversized_meta() -> TestResult {
    let dir = TempDir::new()?;
    let vault = OpenDalVault::fs("legacy", dir.path().to_path_buf())?;
    let domain = KeyDomain::Sanitized;
    let digest = blake3_of(b"legacy-empty-check")?;
    assert!(
        vault
            .put_object(domain, &digest, Bytes::new())
            .await
            .is_err()
    );
    let oversized_meta = VaultMeta {
        raw_recipient: "x".repeat(1024 * 1024 + 1),
        ..meta()
    };
    assert!(vault.put_vault_meta(&oversized_meta).await.is_err());
    #[cfg(unix)]
    {
        let payload = Bytes::from_static(b"opaque-ciphertext");
        let rel = tv_vault::object_rel_path(domain, &digest);
        let entry = dir.path().join(rel);
        if let Some(parent) = entry.parent() {
            fs::create_dir_all(parent)?;
        }
        let external = dir.path().join("external");
        fs::write(&external, b"outside")?;
        symlink(&external, &entry)?;
        assert!(vault.put_object(domain, &digest, payload).await.is_err());
        assert_eq!(fs::read(&external)?, b"outside");
    }
    Ok(())
}
