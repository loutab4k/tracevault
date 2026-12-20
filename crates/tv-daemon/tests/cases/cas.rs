use std::fs;

use serde_json::json;
use tempfile::TempDir;
use tv_daemon::OpaqueCasStore;
use tv_spec::{CaseId, KeyDomain, RevisionNumber};
use tv_vault::{AgeSanitizedKeyRing, VaultMeta, blake3_of};

use crate::{CASE, Result, config, meta, support::Server};

#[tokio::test]
async fn metadata_enforces_split_recipients_and_independent_limit() -> Result {
    let tmp = TempDir::new()?;
    let mut cfg = config(&tmp)?;
    cfg.max_object_bytes = 32;
    let server = Server::start(&cfg).await?;
    let path = "/v1/vault/meta";
    let array = br#"["0.2","blake3","first","second"]"#;
    assert_eq!(server.request("PUT", path, array).await?.status, 400);
    let initial = meta();
    let mut extra = json!(initial);
    extra["unknown"] = json!("invalid");
    assert_eq!(
        server
            .request("PUT", path, &serde_json::to_vec(&extra)?)
            .await?
            .status,
        400
    );
    let mut invalid = initial.clone();
    invalid
        .raw_recipient
        .clone_from(&invalid.sanitized_recipient);
    for (value, status) in [
        (invalid, 400),
        (initial.clone(), 204),
        (initial.clone(), 204),
        (
            VaultMeta {
                raw_recipient: String::new(),
                ..meta()
            },
            400,
        ),
        (
            VaultMeta {
                sanitized_recipient: "changed".into(),
                ..meta()
            },
            409,
        ),
    ] {
        assert_eq!(
            server
                .request("PUT", path, &serde_json::to_vec(&value)?)
                .await?
                .status,
            status
        );
    }
    assert_eq!(
        server.request("GET", path, b"").await?.json()?,
        json!(initial)
    );
    assert_eq!(
        server
            .request("PUT", path, &vec![0; 1024 * 1024 + 1])
            .await?
            .status,
        413
    );
    Ok(())
}

#[tokio::test]
async fn metadata_rejects_padding_and_pins_format_and_hash() -> Result {
    let tmp = TempDir::new()?;
    let server = Server::start(&config(&tmp)?).await?;
    let path = "/v1/vault/meta";
    for (field, input) in [
        ("raw_recipient", " first"),
        ("sanitized_recipient", "second\n"),
        ("format_version", ""),
        ("format_version", "  "),
        ("hash_algorithm", ""),
        ("hash_algorithm", "\t"),
    ] {
        let mut bad = json!(meta());
        bad[field] = json!(input);
        let response = server
            .request("PUT", path, &serde_json::to_vec(&bad)?)
            .await?;
        assert_eq!(response.status, 400, "{field}");
    }
    let original = serde_json::to_vec(&meta())?;
    assert_eq!(server.request("PUT", path, &original).await?.status, 204);
    for field in ["format_version", "hash_algorithm"] {
        let mut changed = json!(meta());
        changed[field] = json!("different");
        let body = serde_json::to_vec(&changed)?;
        assert_eq!(server.request("PUT", path, &body).await?.status, 409);
    }
    assert_eq!(server.request("GET", path, b"").await?.body, original);
    Ok(())
}

#[tokio::test]
async fn metadata_upload_binds_both_recipients_to_loaded_key() -> Result {
    let tmp = TempDir::new()?;
    let cfg = config(&tmp)?;
    let keys = AgeSanitizedKeyRing::generate();
    keys.save_file_0600(&cfg.sanitized_key)?;
    let server = Server::start(&cfg).await?;
    let path = "/v1/vault/meta";
    let recipient = keys.recipient_string();
    for (raw, sanitized) in [
        ("other", "wrong"),
        (&recipient, "wrong"),
        (&recipient, &recipient),
    ] {
        let value = VaultMeta {
            raw_recipient: raw.into(),
            sanitized_recipient: sanitized.into(),
            ..meta()
        };
        let response = server
            .request("PUT", path, &serde_json::to_vec(&value)?)
            .await?;
        assert!(matches!(response.status, 400 | 409));
        assert!(!cfg.vault_dir.join("vault.meta.json").try_exists()?);
    }
    let good = VaultMeta {
        sanitized_recipient: recipient,
        ..meta()
    };
    assert_eq!(
        server
            .request("PUT", path, &serde_json::to_vec(&good)?)
            .await?
            .status,
        204
    );
    Ok(())
}

#[tokio::test]
async fn empty_uploads_do_not_overwrite_existing_payloads() -> Result {
    let tmp = TempDir::new()?;
    let cfg = config(&tmp)?;
    let server = Server::start(&cfg).await?;
    let id = CaseId::parse(CASE)?;
    let rev = RevisionNumber::new(1)?;
    let digest = blake3_of(b"file")?;
    let original = b"age-encryption.org/v1\noriginal".as_slice();
    for (path, file, payload) in [
        (
            format!("/v1/objects/raw/{digest}"),
            tv_vault::object_rel_path(KeyDomain::Raw, &digest),
            original,
        ),
        (
            format!("/v1/refs/{CASE}/1"),
            tv_vault::ref_rel_path(&id, rev),
            original,
        ),
        (
            format!("/v1/proofs/{CASE}/1"),
            tv_vault::proof_rel_path(&id, rev),
            br#"{"original":true}"#,
        ),
    ] {
        assert_eq!(server.request("PUT", &path, payload).await?.status, 204);
        assert_eq!(server.request("PUT", &path, b"").await?.status, 400);
        assert_eq!(fs::read(cfg.vault_dir.join(file))?, payload);
    }
    Ok(())
}

#[tokio::test]
async fn authenticated_cas_lifecycle_and_limits() -> Result {
    let tmp = TempDir::new()?;
    let mut cfg = config(&tmp)?;
    cfg.max_object_bytes = 32;
    let server = Server::start(&cfg).await?;
    let digest = blake3_of(b"same plaintext")?;
    for domain in ["raw", "sanitized"] {
        let path = format!("/v1/objects/{domain}/{digest}");
        let bytes = format!("age-encryption.org/v1\n{domain}");
        assert_eq!(server.request("HEAD", &path, b"").await?.status, 404);
        assert_eq!(
            server.request("PUT", &path, bytes.as_bytes()).await?.status,
            204
        );
        let head = server.request("HEAD", &path, b"").await?;
        assert_eq!(head.status, 200);
        assert!(
            head.headers
                .to_lowercase()
                .contains(&format!("content-length: {}", bytes.len()))
        );
        assert_eq!(head.body, b"");
        assert_eq!(server.request("PUT", &path, &[0; 33]).await?.status, 413);
        assert_eq!(
            server.request("GET", &path, b"").await?.body,
            bytes.as_bytes()
        );
    }
    for path in [
        "/v1/objects/raw/not-a-digest",
        "/v1/refs/%2Fetc/1",
        "/v1/refs/abc/0",
        &format!("/v1/objects/plain/{digest}"),
    ] {
        assert_eq!(server.request("PUT", path, b"x").await?.status, 400);
    }
    let path = format!("/v1/refs/{CASE}/1");
    let reference = b"age-encryption.org/v1\nref";
    assert_eq!(server.request("PUT", &path, reference).await?.status, 204);
    assert_eq!(server.request("GET", &path, b"").await?.body, reference);
    assert_eq!(
        server.request("GET", "/v1/refs", b"").await?.json()?,
        json!([{"case_id":CASE,"revision":1}])
    );
    let proof = br#"{"verified":true}"#;
    assert_eq!(
        server
            .request("PUT", &format!("/v1/proofs/{CASE}/1"), proof)
            .await?
            .status,
        204
    );
    let store = OpaqueCasStore::new(&cfg.vault_dir, 32)?;
    assert_eq!(
        store
            .get_proof(&CaseId::parse(CASE)?, RevisionNumber::new(1)?)?
            .as_ref(),
        proof
    );
    Ok(())
}

#[tokio::test]
async fn concurrent_metadata_initialization_has_one_winner() -> Result {
    let tmp = TempDir::new()?;
    let server = Server::start(&config(&tmp)?).await?;
    let path = "/v1/vault/meta";
    let first = serde_json::to_vec(&meta())?;
    let second = serde_json::to_vec(&VaultMeta {
        raw_recipient: "third".into(),
        ..meta()
    })?;
    let (a, b) = tokio::try_join!(
        server.request("PUT", path, &first),
        server.request("PUT", path, &second)
    )?;
    assert!(matches!((a.status, b.status), (204, 409) | (409, 204)));
    let stored = server.request("GET", path, b"").await?;
    assert_eq!(stored.body, if a.status == 204 { first } else { second });
    Ok(())
}
