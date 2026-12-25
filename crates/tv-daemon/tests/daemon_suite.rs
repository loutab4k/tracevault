mod cases;
mod support;

use std::fs;

use secrecy::SecretString;
use serde_json::{Value, json};
use tempfile::TempDir;
use tv_daemon::{
    BearerAuth, DaemonAuthMode, DaemonConfig, DaemonError, DaemonState, OpaqueCasStore,
};
use tv_index::{DistilledRevisionWrite, IndexWriter, SqliteIndex};
use tv_spec::{CaseCard, CaseId, CaseManifest, HexDigest64, KeyDomain, RevisionNumber};
use tv_vault::{
    AgeSanitizedKeyRing, SanitizedKeyRing, VaultMeta, blake3_of, seal_sanitized_object,
};

use support::Server;

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;
const TOKEN: &str = "0123456789abcdef0123456789abcdef";
const CASE: &str = "2026-12-03_t3_11111111";
const NDA: &str = "2026-12-03_t3_22222222";

fn config(tmp: &TempDir) -> Result<DaemonConfig> {
    Ok(DaemonConfig::new(tmp.path().canonicalize()?, TOKEN.into()))
}

fn meta() -> VaultMeta {
    VaultMeta {
        format_version: "0.2".into(),
        hash_algorithm: "blake3".into(),
        raw_recipient: "first".into(),
        sanitized_recipient: "second".into(),
    }
}

#[test]
fn auth_rejects_malformed_credentials_and_redacts_debug() -> Result {
    for weak in [
        TOKEN[..31].to_owned(),
        format!("{TOKEN} "),
        format!("a\n{TOKEN}"),
        format!("{TOKEN}\u{7f}"),
    ] {
        assert!(BearerAuth::new(&SecretString::from(weak)).is_err());
    }
    let cfg = config(&TempDir::new()?)?;
    let auth = match &cfg.auth {
        DaemonAuthMode::Legacy(token) => BearerAuth::new(token)?,
        DaemonAuthMode::Scoped { .. } => return Err("expected legacy auth mode".into()),
    };
    assert!(!format!("{cfg:?} {auth:?}").contains(TOKEN));
    Ok(())
}

#[test]
fn scoped_auth_without_tokens_is_rejected() -> Result {
    let tmp = TempDir::new()?;
    let cfg = config(&tmp)?.with_scoped_tokens(None, None);
    assert!(matches!(
        DaemonState::from_config(&cfg),
        Err(DaemonError::Token)
    ));
    Ok(())
}

#[tokio::test]
async fn shutdown_transitions_healthz_to_draining_503() -> Result {
    use axum::{body::Body, extract::Request, http::StatusCode};
    use tower::ServiceExt;

    let tmp = TempDir::new()?;
    let state = std::sync::Arc::new(DaemonState::from_config(&config(&tmp)?)?);
    let app = tv_daemon::build_router(std::sync::Arc::clone(&state));
    let before = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/healthz")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(before.status(), StatusCode::OK);
    let before_body: Value =
        serde_json::from_slice(&axum::body::to_bytes(before.into_body(), 64 * 1024).await?)?;
    assert_eq!(before_body["ok"], true);
    assert_eq!(before_body["draining"], false);

    state.shutdown();

    let after = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/healthz")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(after.status(), StatusCode::SERVICE_UNAVAILABLE);
    let after_body: Value =
        serde_json::from_slice(&axum::body::to_bytes(after.into_body(), 64 * 1024).await?)?;
    assert_eq!(after_body["ok"], false);
    assert_eq!(after_body["draining"], true);

    let drained_api = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/v1/refs")
                .header("authorization", format!("Bearer {TOKEN}"))
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(drained_api.status(), StatusCode::SERVICE_UNAVAILABLE);
    Ok(())
}

#[tokio::test]
async fn only_health_is_public() -> Result {
    let tmp = TempDir::new()?;
    let server = Server::start(&config(&tmp)?).await?;
    let health = server.send("GET", "/healthz", "", b"").await?;
    assert_eq!(health.status, 200);
    assert_eq!(
        health.json()?,
        json!({"ok":true,"draining":false,"raw_custody":false,"secondary_configured":false,"mcp_enabled":false,"format_version":"0.2"})
    );
    for (method, path) in [
        ("GET", "/v1/refs"),
        ("PUT", "/v1/vault/meta"),
        ("POST", "/mcp"),
        ("GET", "/mcp"),
        ("DELETE", "/mcp"),
    ] {
        for headers in [
            "",
            "Authorization: Bearer 0123456789abcdef0123456789abcde0\r\n",
            &format!("Authorization: Bearer {TOKEN}\r\nAuthorization: Bearer bad\r\n"),
        ] {
            let denied = server.send(method, path, headers, b"").await?;
            assert_eq!(denied.status, 401);
            assert!(!String::from_utf8_lossy(&denied.body).contains(TOKEN));
        }
    }
    assert_eq!(server.request("POST", "/mcp", b"").await?.status, 503);
    let origin = |authority: &str| -> Result<String> {
        let uri = axum::http::Uri::builder()
            .scheme("http")
            .authority(authority)
            .path_and_query("/")
            .build()?;
        Ok(format!(
            "Authorization: Bearer {TOKEN}\r\nOrigin: {}\r\n",
            uri.to_string().trim_end_matches('/')
        ))
    };
    let foreign = origin("example.org")?;
    let denied = server
        .send("PUT", "/v1/refs/abc/1", &foreign, b"blocked")
        .await?;
    assert_eq!(denied.status, 403);
    let same = origin(&server.addr.to_string())?;
    let refs = server.send("GET", "/v1/refs", &same, b"").await?;
    assert_eq!(refs.status, 200);
    assert_eq!(refs.json()?, json!([]));
    assert!(
        refs.headers
            .to_lowercase()
            .contains("cache-control: no-store")
    );
    Ok(())
}

fn manifest(id: &str, card: &tv_spec::Blake3Digest) -> Result<Value> {
    let restricted = id == NDA;
    Ok(json!({
        "schema_version":"0.2","case_id":id,"revision":1,
        "data_rights":if restricted {"client_nda"}else{"own_open"},
        "sensitivity":if restricted {"secret"}else{"normal"},
        "link_confidence":"exact","project":{},"provenance":{"clients":["t3"]},
        "signals":{"outcome":"success","verification_ran":true,"tests_passed":true,
            "human_corrections":0,"benchmark_candidate":false},
        "artifacts":[],
        "files_sha256":{"raw/source":"a".repeat(64),"distilled/card.json":"b".repeat(64)},
        "files_blake3":{"raw/source":blake3_of(b"archive")?,"distilled/card.json":card}
    }))
}

fn seed(cfg: &DaemonConfig) -> Result<AgeSanitizedKeyRing> {
    let store = OpaqueCasStore::new(&cfg.vault_dir, cfg.max_object_bytes)?;
    let keys = AgeSanitizedKeyRing::generate();
    keys.save_file_0600(&cfg.sanitized_key)?;
    let separate = AgeSanitizedKeyRing::generate();
    store.put_vault_meta(&VaultMeta {
        raw_recipient: separate.recipient_string(),
        sanitized_recipient: keys.recipient_string(),
        ..meta()
    })?;
    let (_, opaque) = seal_sanitized_object(b"archive", &separate)?;
    drop(separate);
    store.put_object(KeyDomain::Raw, &blake3_of(b"archive")?, &opaque)?;
    let idx = SqliteIndex::open(&cfg.index_db)?;
    for id in [CASE, NDA] {
        let card: CaseCard = serde_json::from_value(json!({
            "case_id":id,"title":"Fix provenance","stack":["rust"],"goal":"Check signature",
            "outcome":"success","what_worked":[],"dead_ends":[],"error_tags":[],
            "verification_commands":[],"metrics":{"event_count":1,"tool_calls":0,"duration_sec":1,"models":[]}
        }))?;
        let (digest, ciphertext) = seal_sanitized_object(&serde_json::to_vec(&card)?, &keys)?;
        store.put_object(KeyDomain::Sanitized, &digest, &ciphertext)?;
        let manifest: CaseManifest = serde_json::from_value(manifest(id, &digest)?)?;
        let encrypted = keys.encrypt_sanitized(&serde_json::to_vec(&manifest)?)?;
        store.put_ref(manifest.case_id(), manifest.revision(), &encrypted)?;
        idx.record_distilled_revision(&DistilledRevisionWrite {
            manifest,
            card,
            manifest_sha256: HexDigest64::parse("sha256", "c".repeat(64))?,
            sanitized_excerpt: "Fix provenance".into(),
            created_at: "2026-12-03T09:00:00Z".into(),
            updated_at: "2026-12-03T09:00:00Z".into(),
        })?;
    }
    Ok(keys)
}

#[tokio::test]
async fn cas_replays_are_idempotent_and_conflicts_preserve_original_bytes() -> Result {
    let tmp = TempDir::new()?;
    let cfg = config(&tmp)?;
    let server = Server::start(&cfg).await?;
    let digest = blake3_of(b"same plaintext")?;
    let first = b"age-encryption.org/v1\nfirst";
    let other = b"age-encryption.org/v1\nother";
    for path in [
        format!("/v1/objects/raw/{digest}"),
        format!("/v1/objects/sanitized/{digest}"),
        format!("/v1/refs/{CASE}/1"),
    ] {
        for _ in 0..2 {
            assert_eq!(server.request("PUT", &path, first).await?.status, 204);
        }
        assert_eq!(server.request("PUT", &path, other).await?.status, 409);
        assert_eq!(server.request("GET", &path, b"").await?.body, first);
    }
    let path = format!("/v1/refs/{CASE}/2");
    let (a, b) = tokio::try_join!(
        server.request("PUT", &path, first),
        server.request("PUT", &path, other)
    )?;
    assert!(matches!((a.status, b.status), (204, 409) | (409, 204)));
    assert_eq!(
        server.request("GET", &path, b"").await?.body,
        if a.status == 204 { first } else { other }
    );
    Ok(())
}

#[tokio::test]
async fn rejects_non_age_objects_and_refs_before_publishing() -> Result {
    let tmp = TempDir::new()?;
    let server = Server::start(&config(&tmp)?).await?;
    for path in [
        format!("/v1/objects/raw/{}", blake3_of(b"bad")?),
        format!("/v1/refs/{CASE}/1"),
    ] {
        for invalid in [
            b"plaintext".as_slice(),
            b"age-encryption.org/v1",
            b"age-encryption.org/v1\n",
            b"age-encryption.org/v1\r\nbad",
            b"age-encryption.org/v2\nbad",
        ] {
            assert_eq!(server.request("PUT", &path, invalid).await?.status, 400);
        }
        assert_eq!(server.request("GET", &path, b"").await?.status, 404);
    }
    Ok(())
}

#[tokio::test]
async fn proofs_are_bounded_json_independent_of_the_object_limit() -> Result {
    let tmp = TempDir::new()?;
    let mut cfg = config(&tmp)?;
    cfg.max_object_bytes = 32;
    let server = Server::start(&cfg).await?;
    let path = format!("/v1/proofs/{CASE}/1");
    let mut proof = br#"{"verified":true}"#.to_vec();
    proof.resize(64 * 1024, b' ');
    assert_eq!(server.request("PUT", &path, &proof).await?.status, 204);
    proof.push(b' ');
    for invalid in [b"{".as_slice(), b"true false", &proof] {
        assert_eq!(server.request("PUT", &path, invalid).await?.status, 400);
    }
    let file = tv_vault::proof_rel_path(&CaseId::parse(CASE)?, RevisionNumber::new(1)?);
    assert_eq!(
        fs::read(tv_spec::join_rel_components(&cfg.vault_dir, &file))?.len(),
        64 * 1024
    );
    assert_eq!(server.request("PUT", &path, b"{}").await?.status, 204);
    Ok(())
}

#[test]
fn startup_rejects_mismatched_sanitized_key_even_without_an_index() -> Result {
    let tmp = TempDir::new()?;
    let cfg = config(&tmp)?;
    let store = OpaqueCasStore::new(&cfg.vault_dir, cfg.max_object_bytes)?;
    let key = AgeSanitizedKeyRing::generate();
    store.put_vault_meta(&VaultMeta {
        sanitized_recipient: key.recipient_string(),
        ..meta()
    })?;
    AgeSanitizedKeyRing::generate().save_file_0600(&cfg.sanitized_key)?;
    assert!(matches!(
        tv_daemon::DaemonState::from_config(&cfg),
        Err(tv_daemon::DaemonError::Conflict)
    ));
    key.save_file_0600(&cfg.sanitized_key)?;
    tv_daemon::DaemonState::from_config(&cfg)?;
    Ok(())
}

#[tokio::test]
async fn replacement_index_revokes_cached_mcp_access_in_the_same_session() -> Result {
    use tv_spec::{Classification, DataRights, Sensitivity};
    let tmp = TempDir::new()?;
    let cfg = config(&tmp)?;
    seed(&cfg)?;
    let next = cfg.index_db.with_extension("sqlite.next");
    fs::copy(&cfg.index_db, &next)?;
    {
        let index = SqliteIndex::open(&next)?;
        index.ratchet_classification(
            &CaseId::parse(CASE)?,
            Classification::new(DataRights::ClientNda, Sensitivity::Secret),
        )?;
    }
    let server = Server::start(&cfg).await?;
    let headers = support::mcp_session(&server).await?;
    let read = json!({"name":"read_case","arguments":{"case_id":CASE,"view":"card"}});
    let before = support::rpc(&server, &headers, 2, "tools/call", read.clone()).await?;
    assert!(
        before["result"]["content"][0]["text"]
            .as_str()
            .is_some_and(|s| s.contains("Fix provenance"))
    );
    let original_time = fs::metadata(&cfg.index_db)?.modified()?;
    fs::File::options()
        .write(true)
        .open(&next)?
        .set_modified(original_time)?;
    assert_eq!(fs::metadata(&next)?.modified()?, original_time);
    fs::rename(&next, &cfg.index_db)?;
    let after = support::rpc(&server, &headers, 3, "tools/call", read).await?;
    assert_eq!(after["error"]["message"], "case or object not found");
    assert!(after.get("result").is_none());
    let search = json!({"name":"search_cases","arguments":{"query":"provenance"}});
    let result = support::rpc(&server, &headers, 4, "tools/call", search).await?;
    let text = result["result"]["content"][0]["text"]
        .as_str()
        .ok_or("missing search results")?;
    assert!(!text.contains(CASE));
    Ok(())
}
