#[path = "suite/observed.rs"]
mod observed;
#[path = "suite/replicate.rs"]
mod replicate;
#[cfg(feature = "raw-custody")]
#[path = "suite/workflow.rs"]
mod workflow;

use std::collections::BTreeMap;

use bytes::Bytes;
use tempfile::TempDir;
use tv_spec::{Blake3Digest, CaseId, KeyDomain, RevisionNumber};
use tv_vault::{
    AgeSanitizedKeyRing, BackendHealthStatus, DEFAULT_MAX_DECOMPRESSED_BYTES, OpenDalVault,
    SanitizedKeyRing, SanitizedVaultReader, VaultBackend, VaultError, VaultMeta, blake3_of,
    open_sanitized_object, seal_sanitized_object,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn vault_meta(name: &str) -> VaultMeta {
    VaultMeta {
        format_version: "0.2".into(),
        hash_algorithm: "blake3".into(),
        raw_recipient: format!("{name}-raw"),
        sanitized_recipient: format!("{name}-sanitized"),
    }
}

#[cfg(unix)]
#[test]
fn filesystem_staging_is_private_and_never_uses_symlinks() -> TestResult {
    use std::fs;
    use std::os::unix::fs::{PermissionsExt, symlink};
    let dir = TempDir::new()?;
    let staging = dir.path().join(".tmp");
    OpenDalVault::fs_existing("read-only", dir.path())?;
    assert!(!staging.exists());
    OpenDalVault::fs("primary", dir.path().to_owned())?;
    assert_eq!(
        staging.symlink_metadata()?.permissions().mode() & 0o777,
        0o700
    );
    fs::set_permissions(&staging, fs::Permissions::from_mode(0o755))?;
    OpenDalVault::fs("primary", dir.path().to_owned())?;
    assert_eq!(
        staging.symlink_metadata()?.permissions().mode() & 0o777,
        0o700
    );
    let linked = TempDir::new()?;
    symlink(&staging, linked.path().join(".tmp"))?;
    assert!(OpenDalVault::fs("linked", linked.path().to_owned()).is_err());
    let file = TempDir::new()?;
    fs::write(file.path().join(".tmp"), b"keep")?;
    assert!(OpenDalVault::fs("file", file.path().to_owned()).is_err());
    assert_eq!(fs::read(file.path().join(".tmp"))?, b"keep");
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn filesystem_rejects_staging_redirected_after_open() -> TestResult {
    use std::fs;
    let dir = TempDir::new()?;
    let external = TempDir::new()?;
    let vault = OpenDalVault::fs("primary", dir.path().to_owned())?;
    let staging = dir.path().join(".tmp");
    fs::rename(&staging, dir.path().join("old"))?;
    std::os::unix::fs::symlink(external.path(), staging)?;
    let meta = vault_meta("never-published");
    assert!(vault.put_vault_meta_if_absent(&meta).await.is_err());
    assert!(vault.put_vault_meta(&meta).await.is_err());
    assert!(!dir.path().join("vault.meta.json").exists());
    assert_eq!(fs::read_dir(external.path())?.count(), 0);
    Ok(())
}

#[tokio::test]
async fn opening_existing_vault_defers_atomic_staging_until_first_write() -> TestResult {
    use std::fs;
    let dir = TempDir::new()?;
    let vault = OpenDalVault::fs_existing("existing", dir.path())?;
    assert!(matches!(
        vault.get_vault_meta().await,
        Err(VaultError::NotFound(_))
    ));
    assert_eq!(fs::read_dir(dir.path())?.count(), 0);
    let meta = vault_meta("original");
    assert!(vault.put_vault_meta_if_absent(&meta).await?);
    assert!(dir.path().join(".tmp").is_dir());
    let saved = dir.path().join("saved");
    fs::hard_link(dir.path().join("vault.meta.json"), &saved)?;
    vault.put_vault_meta(&vault_meta("replacement")).await?;
    assert_eq!(
        serde_json::from_slice::<VaultMeta>(&fs::read(saved)?)?,
        meta
    );
    Ok(())
}

#[tokio::test]
async fn filesystem_has_a_single_winner_for_concurrent_metadata_creation() -> TestResult {
    let dir = TempDir::new()?;
    let primary = OpenDalVault::fs("first", dir.path().to_owned())?;
    let secondary = OpenDalVault::fs("second", dir.path().to_owned())?;
    let first = vault_meta("first");
    let second = vault_meta("second");
    let (a, b) = tokio::join!(
        primary.put_vault_meta_if_absent(&first),
        secondary.put_vault_meta_if_absent(&second),
    );
    let (first_created, second_created) = (a?, b?);
    assert_ne!(first_created, second_created);
    let (winner, loser) = if first_created {
        (first, second)
    } else {
        (second, first)
    };
    assert_eq!(secondary.get_vault_meta().await?, winner);
    assert!(!primary.put_vault_meta_if_absent(&loser).await?);
    assert_eq!(primary.get_vault_meta().await?, winner);
    assert_eq!(std::fs::read_dir(dir.path().join(".tmp"))?.count(), 0);
    Ok(())
}

#[tokio::test]
async fn filesystem_replaces_objects_refs_and_metadata_without_truncating_readers() -> TestResult {
    use std::fs;
    let dir = TempDir::new()?;
    let root = dir.path().join("vault");
    let vault = OpenDalVault::fs("primary", root.clone())?;
    let domain = KeyDomain::Sanitized;
    let digest = blake3_of(b"same content")?;
    let id = CaseId::parse("replica")?;
    let revision = RevisionNumber::new(1)?;
    let old = Bytes::from_static(b"original");
    vault.put_object(domain, &digest, old.clone()).await?;
    vault.put_ref(&id, revision, old.clone()).await?;
    let previous = vault_meta("original");
    vault.put_vault_meta(&previous).await?;
    fs::hard_link(
        root.join(tv_vault::object_rel_path(domain, &digest)),
        dir.path().join("object"),
    )?;
    fs::hard_link(
        root.join(tv_vault::ref_rel_path(&id, revision)),
        dir.path().join("reference"),
    )?;
    fs::hard_link(root.join("vault.meta.json"), dir.path().join("meta"))?;
    let new = Bytes::from_static(b"replacement");
    vault.put_object(domain, &digest, new.clone()).await?;
    vault.put_ref(&id, revision, new.clone()).await?;
    let next = vault_meta("replacement");
    vault.put_vault_meta(&next).await?;
    assert_eq!(fs::read(dir.path().join("object"))?, old);
    assert_eq!(fs::read(dir.path().join("reference"))?, old);
    assert_eq!(
        serde_json::from_slice::<VaultMeta>(&fs::read(dir.path().join("meta"))?)?,
        previous
    );
    assert_eq!(vault.get_object(domain, &digest).await?, new);
    assert_eq!(vault.get_ref(&id, revision).await?, new);
    assert_eq!(vault.get_vault_meta().await?, next);
    Ok(())
}

#[tokio::test]
async fn sanitized_cas_roundtrip_and_tamper_detection_on_memory_and_fs() -> TestResult {
    let keys = AgeSanitizedKeyRing::generate();
    let payload = b"sanitized trajectory event line\n".repeat(120);
    let (digest, ciphertext) = seal_sanitized_object(&payload, &keys)?;

    let mem = OpenDalVault::memory("mem-test")?;
    let meta = VaultMeta {
        format_version: "0.2".to_owned(),
        hash_algorithm: "blake3".to_owned(),
        raw_recipient: "age1rawexample".to_owned(),
        sanitized_recipient: keys.recipient_string(),
    };
    assert_eq!(
        mem.health_check().await?.status,
        BackendHealthStatus::Uninitialized
    );
    mem.put_vault_meta(&meta).await?;
    assert_eq!(mem.get_vault_meta().await?, meta);
    let health = mem.health_check().await?;
    assert!(health.reachable);
    assert_eq!(health.status, BackendHealthStatus::Ready);

    mem.put_object(KeyDomain::Sanitized, &digest, ciphertext.clone())
        .await?;
    assert!(mem.head_sanitized_object(&digest).await?.is_some());
    let fetched = mem.get_sanitized_object(&digest).await?;
    let restored = open_sanitized_object(&digest, &fetched, &keys, DEFAULT_MAX_DECOMPRESSED_BYTES)?;
    assert_eq!(restored.as_ref(), payload.as_slice());

    let mut tampered = fetched.to_vec();
    let mid = tampered.len() / 2;
    tampered[mid] ^= 0xff;
    assert!(
        open_sanitized_object(&digest, &tampered, &keys, DEFAULT_MAX_DECOMPRESSED_BYTES).is_err()
    );

    let wrong_digest = blake3_of(b"different payload")?;
    let err = open_sanitized_object(
        &wrong_digest,
        &fetched,
        &keys,
        DEFAULT_MAX_DECOMPRESSED_BYTES,
    );
    assert!(matches!(err, Err(VaultError::IntegrityMismatch { .. })));

    let capped = open_sanitized_object(&digest, &fetched, &keys, 64);
    assert!(matches!(capped, Err(VaultError::Crypto(_))));

    let tmp = TempDir::new()?;
    let fs_vault = OpenDalVault::fs("fs-test", tmp.path().join("vault"))?;
    let case_id = CaseId::parse("2026-12-03_t3_10483c2e")?;
    let rev = RevisionNumber::new(1)?;
    let enc_ref = keys.encrypt_sanitized(b"{\"ok\":true}")?;
    fs_vault.put_ref(&case_id, rev, enc_ref).await?;
    let refs = fs_vault.list_refs(Some(&case_id)).await?;
    assert_eq!(refs.len(), 1);
    assert_eq!(refs[0].case_id, case_id);
    assert_eq!(refs[0].revision, rev);
    Ok(())
}

#[test]
fn identity_file_enforces_0600_permissions_and_never_leaks_secret_in_debug() -> TestResult {
    let tmp = TempDir::new()?;
    let key_path = tmp.path().join("keys/sanitized.agekey");
    let ring = AgeSanitizedKeyRing::generate();
    let dbg_str = format!("{ring:?}");
    assert!(!dbg_str.contains("AGE-SECRET-KEY-"));
    assert!(dbg_str.contains(&ring.recipient_string()));

    ring.save_file_0600(&key_path)?;
    let reloaded = AgeSanitizedKeyRing::load_file(&key_path)?;
    assert_eq!(reloaded.recipient_string(), ring.recipient_string());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o644))?;
        assert!(AgeSanitizedKeyRing::load_file(&key_path).is_err());
    }
    Ok(())
}

fn split_key_manifest(
    files: &BTreeMap<tv_spec::SafeRelPath, Bytes>,
) -> Result<tv_spec::CaseManifest, Box<dyn std::error::Error>> {
    #[cfg(feature = "raw-custody")]
    use sha2::{Digest, Sha256};
    use tv_spec::{
        CaseManifest, CaseManifestInit, CaseSignals, DataRights, HexDigest64, LinkConfidence,
        ProjectMetadata, ProvenanceMetadata, Sensitivity,
    };

    let mut files_sha256 = BTreeMap::new();
    let mut files_blake3 = BTreeMap::new();
    for (rel, data) in files {
        #[cfg(not(feature = "raw-custody"))]
        let sha_hex = "1".repeat(64);
        #[cfg(feature = "raw-custody")]
        let sha_hex = Sha256::digest(data)
            .iter()
            .fold(String::with_capacity(64), |mut acc, b| {
                use std::fmt::Write;
                let _ = write!(&mut acc, "{b:02x}");
                acc
            });
        files_sha256.insert(rel.clone(), HexDigest64::parse("sha256", sha_hex)?);
        files_blake3.insert(rel.clone(), blake3_of(data)?);
    }

    Ok(CaseManifest::new(CaseManifestInit {
        schema_version: "0.2".to_owned(),
        case_id: CaseId::parse("2026-12-03_t3_10483c2e")?,
        revision: RevisionNumber::new(1)?,
        data_rights: DataRights::OwnPrivate,
        sensitivity: Sensitivity::Normal,
        allow_export: true,
        link_confidence: LinkConfidence::Exact,
        project: ProjectMetadata {
            repo_id: Some("github.com/acme/demo".to_owned()),
            cwd_hash: None,
            branch: None,
            base_commit: None,
            final_commit: None,
        },
        provenance: ProvenanceMetadata {
            clients: vec!["t3".to_owned()],
            models: Some(vec!["gpt-5".to_owned()]),
            home_rules_sha: None,
            dotfiles_sha: None,
            parent_session_id: None,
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
    })?)
}

#[cfg(feature = "raw-custody")]
#[tokio::test]
async fn split_key_isolation_prevents_sanitized_key_from_decrypting_raw_and_verifies_upload()
-> TestResult {
    use tv_spec::SafeRelPath;
    use tv_vault::{
        AgeRawKeyRing, open_raw_object, scrub_revision, seal_raw_object, upload_and_verify_revision,
    };

    let san_keys = AgeSanitizedKeyRing::generate();
    let raw_keys = AgeRawKeyRing::generate();
    assert_ne!(san_keys.recipient_string(), raw_keys.recipient_string());

    let raw_secret = concat!(r#"{"raw_secret":"sk-"#, r#"proj-supersecret1234567890"}"#).as_bytes();
    let (raw_digest, raw_ct) = seal_raw_object(raw_secret, &raw_keys)?;
    assert!(
        open_sanitized_object(
            &raw_digest,
            &raw_ct,
            &san_keys,
            DEFAULT_MAX_DECOMPRESSED_BYTES
        )
        .is_err()
    );
    let ok_raw = open_raw_object(
        &raw_digest,
        &raw_ct,
        &raw_keys,
        DEFAULT_MAX_DECOMPRESSED_BYTES,
    )?;
    assert_eq!(ok_raw.as_ref(), raw_secret);

    let san_bytes = Bytes::from_static(b"{\"case_id\":\"2026-12-03_t3_10483c2e\"}\n");
    let raw_bytes = Bytes::from_static(raw_secret);
    let mut files = BTreeMap::new();
    let raw_rel = SafeRelPath::parse("raw/t3_session.json")?;
    let san_rel = SafeRelPath::parse("distilled/card.json")?;
    files.insert(raw_rel.clone(), raw_bytes.clone());
    files.insert(san_rel.clone(), san_bytes.clone());

    let manifest = split_key_manifest(&files)?;

    let tmp = TempDir::new()?;
    let vault = OpenDalVault::fs("primary", tmp.path().join("vault"))?;
    let (report, proof) =
        upload_and_verify_revision(&vault, &san_keys, &raw_keys, &manifest, &files).await?;
    assert_eq!(report.uploaded_objects, 2);
    assert_eq!(report.verified_objects, 2);
    assert_eq!(report.sanitized_objects.len(), 1);
    assert!(report.sanitized_objects.contains_key(&san_rel));
    assert!(!report.sanitized_objects.contains_key(&raw_rel));
    assert_eq!(proof.verified_files(), 2);

    let (report2, _) =
        upload_and_verify_revision(&vault, &san_keys, &raw_keys, &manifest, &files).await?;
    assert_eq!(report2.uploaded_objects, 0);
    assert_eq!(report2.deduplicated_objects, 2);

    let scrubbed = scrub_revision(&vault, &san_keys, &raw_keys, &manifest).await?;
    assert_eq!(scrubbed, 2);
    Ok(())
}

#[test]
fn blake3_digest_prefix_and_strict_domain_allowlist() -> TestResult {
    let digest = Blake3Digest::parse("a".repeat(64))?;
    assert_eq!(digest.prefix2(), "aa");

    let ok_raw = tv_spec::SafeRelPath::parse("raw/t3.json")?;
    let ok_san = tv_spec::SafeRelPath::parse("sanitized/events.jsonl")?;
    let ok_dist = tv_spec::SafeRelPath::parse("distilled/card.json")?;
    let bad_case = tv_spec::SafeRelPath::parse("Raw/t3.json")?;
    let bad_other = tv_spec::SafeRelPath::parse("misc/file.txt")?;

    assert_eq!(tv_vault::domain_for_staged_path(&ok_raw)?, KeyDomain::Raw);
    assert_eq!(
        tv_vault::domain_for_staged_path(&ok_san)?,
        KeyDomain::Sanitized
    );
    assert_eq!(
        tv_vault::domain_for_staged_path(&ok_dist)?,
        KeyDomain::Sanitized
    );
    assert!(matches!(
        tv_vault::domain_for_staged_path(&bad_case),
        Err(VaultError::KeyDomainViolation(_))
    ));
    assert!(matches!(
        tv_vault::domain_for_staged_path(&bad_other),
        Err(VaultError::KeyDomainViolation(_))
    ));
    Ok(())
}

#[test]
fn identity_loader_rejects_symlinks_and_oversized_files_and_fs_existing_does_not_create_dirs()
-> TestResult {
    let tmp = TempDir::new()?;
    let real_key = tmp.path().join("real.agekey");
    let ring = AgeSanitizedKeyRing::generate();
    ring.save_file_0600(&real_key)?;

    #[cfg(unix)]
    {
        let link_key = tmp.path().join("link.agekey");
        std::os::unix::fs::symlink(&real_key, &link_key)?;
        assert!(AgeSanitizedKeyRing::load_file(&link_key).is_err());
    }

    let huge_key = tmp.path().join("huge.agekey");
    std::fs::write(&huge_key, vec![b'A'; 70 * 1024])?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&huge_key, std::fs::Permissions::from_mode(0o600))?;
    }
    assert!(AgeSanitizedKeyRing::load_file(&huge_key).is_err());

    let missing_vault = tmp.path().join("never-created-vault");
    assert!(OpenDalVault::fs_existing("primary", &missing_vault).is_err());
    assert!(!missing_vault.exists());
    Ok(())
}
