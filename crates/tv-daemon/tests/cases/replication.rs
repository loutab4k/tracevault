use std::fs;

use serde_json::json;
use tempfile::TempDir;
use tv_daemon::{
    DaemonConfig, DaemonState, OpaqueCasStore, ReplicationReport, replicate_revision_opaque,
};
use tv_spec::{CaseId, CaseManifest, KeyDomain, RevisionNumber, SecondaryReplicationProof};
use tv_vault::{
    LocalFsVault, OpenDalVault, ReplicationOutcome, SanitizedKeyRing, VaultError, VaultMeta,
    blake3_of,
};

use crate::{CASE, NDA, Result, TOKEN, config, manifest, meta, seed, support::Server};

#[tokio::test]
async fn opaque_replication_binds_proof_to_verified_ciphertexts() -> Result {
    let tmp = TempDir::new()?;
    let mut cfg = config(&tmp)?;
    let secondary = cfg.vault_home.join("secondary");
    cfg.secondary_dir = Some(secondary.clone());
    let keys = seed(&cfg)?;
    let server = Server::start(&cfg).await?;
    let path = format!("/v1/replicate/{CASE}/1");
    let response = server.request("POST", &path, b"").await?;
    assert_eq!(response.status, 200, "{:?}", response.body);
    let result = response.json()?;
    let report: ReplicationReport = serde_json::from_value(result["report"].clone())?;
    assert_eq!(
        (
            report.replicated_objects,
            report.deduplicated_objects,
            report.verified_objects
        ),
        (2, 0, 2)
    );
    assert_eq!(
        result["proof"],
        json!({"case_id":CASE,"revision":1,"primary_backend_id":"primary","secondary_backend_id":"secondary","verified_objects":2})
    );
    let store = OpaqueCasStore::new(&cfg.vault_dir, cfg.max_object_bytes)?;
    let id = CaseId::parse(CASE)?;
    let rev = RevisionNumber::new(1)?;
    let encrypted = store.get_ref(&id, rev)?;
    assert_eq!(
        fs::read(tv_spec::join_rel_components(
            &secondary,
            &tv_vault::ref_rel_path(&id, rev)
        ))?,
        encrypted
    );
    let decoded: CaseManifest = serde_json::from_slice(&keys.decrypt_sanitized(&encrypted)?)?;
    for (rel, digest) in decoded.files_blake3() {
        let domain = tv_vault::domain_for_staged_path(rel)?;
        let file = tv_vault::object_rel_path(domain, digest);
        assert_eq!(
            fs::read(tv_spec::join_rel_components(&secondary, &file))?,
            fs::read(tv_spec::join_rel_components(&cfg.vault_dir, &file))?
        );
    }
    let primary = LocalFsVault::open_existing(&cfg.vault_dir)?;
    let backup = LocalFsVault::open_existing(&secondary)?;
    let ReplicationOutcome {
        report: again,
        proof,
    } = replicate_revision_opaque(&primary, &backup, &keys, &id, rev, "  secondary\t").await?;
    assert_eq!(again.secondary_backend_id, "secondary");
    assert_eq!(
        proof,
        SecondaryReplicationProof::new(id, rev, "primary", "secondary", 2)?
    );
    assert_eq!(
        (again.replicated_objects, again.deduplicated_objects),
        (0, 2)
    );
    let raw = tv_vault::object_rel_path(KeyDomain::Raw, &blake3_of(b"archive")?);
    let mut broken = fs::read(secondary.join(&raw))?;
    broken[0] ^= 1;
    fs::write(secondary.join(&raw), broken)?;
    let repaired = server.request("POST", &path, b"").await?.json()?;
    assert_eq!(repaired["report"]["replicated_objects"], 1);
    assert_eq!(
        fs::read(secondary.join(&raw))?,
        fs::read(cfg.vault_dir.join(raw))?
    );
    let metadata = secondary.join("vault.meta.json");
    for field in [
        "raw_recipient",
        "sanitized_recipient",
        "format_version",
        "hash_algorithm",
    ] {
        let mut changed = json!(store.get_vault_meta()?);
        changed[field] = json!("different");
        let bytes = serde_json::to_vec(&changed)?;
        fs::write(&metadata, &bytes)?;
        assert_eq!(
            server.request("POST", &path, b"").await?.status,
            409,
            "{field}"
        );
        assert_eq!(fs::read(&metadata)?, bytes);
    }
    #[cfg(unix)]
    {
        fs::copy(cfg.vault_dir.join("vault.meta.json"), &metadata)?;
        fs::hard_link(&metadata, tmp.path().join("outside"))?;
        assert_eq!(server.request("POST", &path, b"").await?.status, 409);
    }
    Ok(())
}

#[tokio::test]
async fn replication_rejects_unbound_recipients_before_copying() -> Result {
    let tmp = TempDir::new()?;
    let mut cfg = config(&tmp)?;
    let secondary = cfg.vault_home.join("secondary");
    cfg.secondary_dir = Some(secondary.clone());
    let keys = seed(&cfg)?;
    let server = Server::start(&cfg).await?;
    let path = format!("/v1/replicate/{CASE}/1");
    let recipient = keys.recipient_string();
    for (raw, sanitized) in [
        ("other", "wrong"),
        (&recipient, "wrong"),
        (&recipient, &recipient),
    ] {
        let bad = VaultMeta {
            raw_recipient: raw.into(),
            sanitized_recipient: sanitized.into(),
            ..meta()
        };
        fs::write(
            cfg.vault_dir.join("vault.meta.json"),
            serde_json::to_vec(&bad)?,
        )?;
        assert!(matches!(
            server.request("POST", &path, b"").await?.status,
            400 | 409
        ));
        assert_eq!(fs::read_dir(&secondary)?.count(), 1);
        assert_eq!(fs::read_dir(secondary.join(".tmp"))?.count(), 0);
    }
    Ok(())
}

#[tokio::test]
async fn replication_rejects_empty_objects_and_refs_without_publishing_a_ref() -> Result {
    let tmp = TempDir::new()?;
    let mut cfg = config(&tmp)?;
    let secondary = cfg.vault_home.join("secondary");
    cfg.secondary_dir = Some(secondary.clone());
    seed(&cfg)?;
    let server = Server::start(&cfg).await?;
    let path = format!("/v1/replicate/{CASE}/1");
    let reference = tv_vault::ref_rel_path(&CaseId::parse(CASE)?, RevisionNumber::new(1)?);
    let object = tv_vault::object_rel_path(KeyDomain::Raw, &blake3_of(b"archive")?);
    for rel in [&object, &reference] {
        let file = cfg.vault_dir.join(rel);
        let original = fs::read(&file)?;
        fs::write(&file, b"")?;
        let response = server.request("POST", &path, b"").await?;
        assert_eq!(response.status, 500);
        assert!(!secondary.join(&reference).try_exists()?);
        assert!(!secondary.join(rel).try_exists()?);
        fs::write(file, original)?;
    }
    Ok(())
}

#[tokio::test]
async fn metadata_errors_identify_the_corrupt_source() -> Result {
    let tmp = TempDir::new()?;
    let mut cfg = config(&tmp)?;
    let secondary = cfg.vault_home.join("secondary");
    cfg.secondary_dir = Some(secondary.clone());
    seed(&cfg)?;
    let server = Server::start(&cfg).await?;
    let meta = "/v1/vault/meta";
    let replicate = format!("/v1/replicate/{CASE}/1");
    assert_eq!(server.request("PUT", meta, b"{").await?.status, 400);
    fs::write(secondary.join("vault.meta.json"), b"{")?;
    assert_eq!(server.request("POST", &replicate, b"").await?.status, 502);
    fs::write(cfg.vault_dir.join("vault.meta.json"), b"{")?;
    assert_eq!(server.request("GET", meta, b"").await?.status, 500);
    assert_eq!(server.request("POST", &replicate, b"").await?.status, 500);
    Ok(())
}

#[tokio::test]
async fn concurrent_replication_initializes_one_consistent_secondary() -> Result {
    let tmp = TempDir::new()?;
    let mut cfg = config(&tmp)?;
    let secondary = cfg.vault_home.join("secondary");
    cfg.secondary_dir = Some(secondary.clone());
    cfg.secondary_backend_id = "  backup  ".into();
    seed(&cfg)?;
    let server = Server::start(&cfg).await?;
    let a = format!("/v1/replicate/{CASE}/1");
    let b = format!("/v1/replicate/{NDA}/1");
    let (first, second) = tokio::try_join!(
        server.request("POST", &a, b""),
        server.request("POST", &b, b"")
    )?;
    for (response, case) in [(first, CASE), (second, NDA)] {
        assert_eq!(response.status, 200);
        let result = response.json()?;
        assert_eq!(result["proof"]["case_id"], case);
        assert_eq!(result["proof"]["verified_objects"], 2);
        assert_eq!(result["proof"]["secondary_backend_id"], "backup");
        assert_eq!(result["report"]["secondary_backend_id"], "backup");
        let file = tv_vault::ref_rel_path(&CaseId::parse(case)?, RevisionNumber::new(1)?);
        assert_eq!(
            fs::read(secondary.join(&file))?,
            fs::read(cfg.vault_dir.join(file))?
        );
    }
    assert_eq!(
        fs::read(secondary.join("vault.meta.json"))?,
        fs::read(cfg.vault_dir.join("vault.meta.json"))?
    );
    Ok(())
}

#[tokio::test]
async fn concurrent_replication_never_accepts_a_competing_vault() -> Result {
    let tmp = TempDir::new()?;
    let mut a = config(&tmp)?;
    let mut b = DaemonConfig::new(a.vault_home.join("other"), TOKEN.into());
    let secondary = a.vault_home.join("secondary");
    a.secondary_dir = Some(secondary.clone());
    b.secondary_dir = Some(secondary.clone());
    seed(&a)?;
    seed(&b)?;
    let first = Server::start(&a).await?;
    let second = Server::start(&b).await?;
    let path = format!("/v1/replicate/{CASE}/1");
    let (left, right) = tokio::try_join!(
        first.request("POST", &path, b""),
        second.request("POST", &path, b"")
    )?;
    let winner = match (left.status, right.status) {
        (200, 409) => &a.vault_dir,
        (409, 200) => &b.vault_dir,
        statuses => return Err(format!("unexpected replication statuses: {statuses:?}").into()),
    };
    let reference = tv_vault::ref_rel_path(&CaseId::parse(CASE)?, RevisionNumber::new(1)?);
    for rel in ["vault.meta.json", &reference] {
        assert_eq!(fs::read(secondary.join(rel))?, fs::read(winner.join(rel))?);
    }
    Ok(())
}

#[tokio::test]
async fn replication_rejects_aliases_and_invalid_manifests() -> Result {
    let tmp = TempDir::new()?;
    let mut cfg = config(&tmp)?;
    let keys = seed(&cfg)?;
    cfg.secondary_dir = Some(cfg.vault_dir.clone());
    assert!(DaemonState::from_config(&cfg).is_err());
    let primary = LocalFsVault::open_existing(&cfg.vault_dir)?;
    let id = CaseId::parse(CASE)?;
    let rev = RevisionNumber::new(1)?;
    let backup = OpenDalVault::memory("backup")?;
    for backend in ["primary", "   "] {
        assert!(
            replicate_revision_opaque(&primary, &backup, &keys, &id, rev, backend)
                .await
                .is_err()
        );
    }
    let mut bad = manifest(CASE, &blake3_of(b"card")?)?;
    for (key, value) in [
        ("case_id", json!(NDA)),
        ("revision", json!(2)),
        ("files_sha256", json!({})),
        ("files_blake3", json!({})),
    ] {
        let old = std::mem::replace(&mut bad[key], value);
        let encrypted = keys.encrypt_sanitized(&serde_json::to_vec(&bad)?)?;
        fs::write(
            cfg.vault_dir.join(tv_vault::ref_rel_path(&id, rev)),
            &encrypted,
        )?;
        let result = replicate_revision_opaque(&primary, &backup, &keys, &id, rev, "backup").await;
        match key {
            "case_id" | "revision" => assert!(matches!(result, Err(VaultError::Conflict(_)))),
            _ => assert!(matches!(result, Err(VaultError::Backend(_)))),
        }
        bad[key] = old;
    }
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn secondary_symlink_cannot_redirect_replication() -> Result {
    let tmp = TempDir::new()?;
    let mut cfg = config(&tmp)?;
    let secondary = cfg.vault_home.join("secondary");
    cfg.secondary_dir = Some(secondary.clone());
    seed(&cfg)?;
    let server = Server::start(&cfg).await?;
    let outside = cfg.vault_home.join("outside");
    fs::create_dir(&outside)?;
    std::os::unix::fs::symlink(&outside, secondary.join("objects"))?;
    let response = server
        .request("POST", &format!("/v1/replicate/{CASE}/1"), b"")
        .await?;
    assert_eq!(response.status, 409);
    assert_eq!(fs::read_dir(outside)?.count(), 0);
    assert!(!secondary.join("refs").try_exists()?);
    Ok(())
}

#[tokio::test]
async fn overlapping_replications_of_shared_objects_all_verify() -> Result {
    let tmp = TempDir::new()?;
    let mut cfg = config(&tmp)?;
    cfg.secondary_dir = Some(cfg.vault_home.join("secondary"));
    seed(&cfg)?;
    let server = Server::start(&cfg).await?;
    let path_a = format!("/v1/replicate/{CASE}/1");
    let path_b = format!("/v1/replicate/{NDA}/1");
    let requests = [&path_a, &path_b]
        .into_iter()
        .cycle()
        .take(16)
        .map(|path| server.request("POST", path, b""));
    let responses = futures_util::future::try_join_all(requests).await?;
    let statuses: Vec<_> = responses.iter().map(|response| response.status).collect();
    assert_eq!(statuses, vec![200; 16]);
    for response in responses {
        assert_eq!(response.json()?["proof"]["verified_objects"], 2);
    }
    Ok(())
}
