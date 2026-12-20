mod support;

use std::fs;

use secrecy::SecretString;
use serde_json::{Value, json};
use tempfile::TempDir;
use tv_daemon::{
    BearerAuth, DaemonConfig, DaemonState, OpaqueCasStore, ReplicationReport,
    replicate_revision_opaque,
};
use tv_index::{DistilledRevisionWrite, IndexWriter, SqliteIndex};
use tv_spec::{
    CaseCard, CaseId, CaseManifest, HexDigest64, KeyDomain, RevisionNumber,
    SecondaryReplicationProof,
};
use tv_vault::{
    AgeSanitizedKeyRing, SanitizedKeyRing, VaultMeta, blake3_of, seal_sanitized_object,
};

use support::{Server, initialize_request, mcp_session, rpc};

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
    let auth = BearerAuth::new(&cfg.auth_token)?;
    assert!(!format!("{cfg:?} {auth:?}").contains(TOKEN));
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn configured_ancestors_resolve_but_vault_links_fail_closed() -> Result {
    use std::os::unix::fs::symlink;
    let tmp = TempDir::new_in("/tmp")?;
    let home = tmp.path().join("home");
    let mut cfg = DaemonConfig::new(home.clone(), TOKEN.into());
    let secondary = home.join("backups/secondary");
    cfg.secondary_dir = Some(secondary.clone());
    let store = OpaqueCasStore::new(&cfg.vault_dir, cfg.max_object_bytes)?;
    seed(&cfg)?;
    let server = Server::start(&cfg).await?;
    let path = format!("/v1/replicate/{CASE}/1");
    assert_eq!(server.request("POST", &path, b"").await?.status, 200);
    assert!(cfg.cache_dir.is_dir());
    assert!(secondary.join("vault.meta.json").is_file());
    let alias = tmp.path().join("alias");
    symlink(&home, &alias)?;
    let via_alias = DaemonConfig::new(alias, TOKEN.into());
    DaemonState::from_config(&via_alias)?;
    for (i, root) in [&cfg.vault_dir, &secondary].into_iter().enumerate() {
        let link = home.join(format!("linked-{i}"));
        symlink(root, &link)?;
        let mut bad = cfg.clone();
        if i == 0 {
            bad.vault_dir = link.join(".");
            assert!(OpaqueCasStore::new(&bad.vault_dir, 1024).is_err());
        } else {
            bad.secondary_dir = Some(link);
        }
        assert!(DaemonState::from_config(&bad).is_err());
    }
    let outside = tmp.path().join("outside");
    fs::create_dir(&outside)?;
    symlink(&outside, cfg.vault_dir.join("proofs"))?;
    assert!(
        store
            .put_proof(&CaseId::parse(CASE)?, RevisionNumber::new(1)?, b"x")
            .is_err()
    );
    assert_eq!(fs::read_dir(outside)?.count(), 0);
    Ok(())
}

#[test]
fn secondary_cannot_nest_in_a_new_case_aliased_vault() -> Result {
    let tmp = TempDir::new()?;
    let mut cfg = config(&tmp)?;
    let probe = cfg.vault_home.join("probe");
    fs::create_dir(&probe)?;
    let insensitive = cfg.vault_home.join("PROBE").try_exists()?;
    let nested = cfg.vault_home.join("VAULT/nested");
    cfg.secondary_dir = Some(nested.join("sec"));
    let result = DaemonState::from_config(&cfg);
    assert_eq!(result.is_err(), insensitive);
    assert_eq!(nested.try_exists()?, !insensitive);
    Ok(())
}

#[test]
fn rejected_secondary_configuration_creates_no_directories() -> Result {
    let tmp = TempDir::new()?;
    let mut cfg = config(&tmp)?;
    let nested = cfg.vault_dir.join("nested");
    let other = cfg.vault_home.join("other");
    for (dir, id) in [
        (nested.join("sec"), "backup"),
        (other.join("sec"), "primary"),
        (other.join("sec"), " primary "),
        (other.join("sec"), "   "),
        (other.join("../sec"), "backup"),
    ] {
        cfg.secondary_dir = Some(dir);
        cfg.secondary_backend_id = id.into();
        assert!(DaemonState::from_config(&cfg).is_err());
        assert!(!nested.try_exists()?);
        assert!(!other.try_exists()?);
    }
    cfg.vault_dir = other.join("vault");
    cfg.secondary_dir = Some(other.clone());
    assert!(DaemonState::from_config(&cfg).is_err());
    assert!(!other.try_exists()?);
    Ok(())
}

#[cfg(unix)]
#[test]
fn configured_paths_cannot_follow_links_inside_either_vault() -> Result {
    use std::os::unix::fs::symlink;
    let tmp = TempDir::new()?;
    let mut cfg = config(&tmp)?;
    let secondary = cfg.vault_home.join("secondary");
    let alias = cfg.vault_home.join("alias");
    let outside = cfg.vault_home.join("outside");
    cfg.secondary_dir = Some(secondary.clone());
    seed(&cfg)?;
    DaemonState::from_config(&cfg)?;
    fs::create_dir(&outside)?;
    symlink(&cfg.vault_dir, &alias)?;
    let mut bad = cfg.clone();
    bad.secondary_dir = Some(alias.join("nested/sec"));
    assert!(DaemonState::from_config(&bad).is_err());
    assert!(!cfg.vault_dir.join("nested").try_exists()?);
    for root in [&cfg.vault_dir, &secondary] {
        symlink(&outside, root.join("redirect"))?;
        let mut bad = cfg.clone();
        bad.cache_dir = root.join("redirect/cache");
        assert!(DaemonState::from_config(&bad).is_err());
    }
    let mut bad = cfg.clone();
    bad.secondary_dir = Some(alias.join("redirect/backup"));
    assert!(DaemonState::from_config(&bad).is_err());
    bad = cfg;
    bad.vault_dir = secondary.join("redirect/vault");
    assert!(DaemonState::from_config(&bad).is_err());
    assert_eq!(fs::read_dir(outside)?.count(), 0);
    Ok(())
}

#[cfg(unix)]
#[test]
fn configured_files_and_cache_reject_symlink_targets_and_traversal() -> Result {
    let tmp = TempDir::new()?;
    let cfg = config(&tmp)?;
    seed(&cfg)?;
    DaemonState::from_config(&cfg)?;
    for (name, original) in [
        ("key", &cfg.sanitized_key),
        ("db", &cfg.index_db),
        ("cache", &cfg.cache_dir),
    ] {
        let link = cfg.vault_home.join(format!("linked-{name}"));
        std::os::unix::fs::symlink(original, &link)?;
        for path in [link, cfg.vault_home.join("missing/../file")] {
            let mut bad = cfg.clone();
            match name {
                "key" => bad.sanitized_key = path,
                "db" => bad.index_db = path,
                _ => bad.cache_dir = path,
            }
            assert!(DaemonState::from_config(&bad).is_err());
        }
    }
    assert!(!cfg.vault_home.join("missing").try_exists()?);
    Ok(())
}

#[cfg(unix)]
#[test]
fn hard_links_cannot_be_read_or_replaced() -> Result {
    let tmp = TempDir::new()?;
    let cfg = config(&tmp)?;
    let store = OpaqueCasStore::new(&cfg.vault_dir, 32)?;
    let digest = blake3_of(b"content")?;
    store.put_object(KeyDomain::Raw, &digest, b"original")?;
    let path = cfg
        .vault_dir
        .join(tv_vault::object_rel_path(KeyDomain::Raw, &digest));
    fs::hard_link(&path, tmp.path().join("outside"))?;
    assert!(store.get_object(KeyDomain::Raw, &digest).is_err());
    assert!(store.head_object(KeyDomain::Raw, &digest).is_err());
    assert!(
        store
            .put_object(KeyDomain::Raw, &digest, b"changed")
            .is_err()
    );
    assert_eq!(fs::read(path)?, b"original");
    Ok(())
}

#[cfg(unix)]
#[test]
fn symlink_components_and_oversized_reads_fail_closed() -> Result {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let tmp = TempDir::new()?;
    let cfg = config(&tmp)?;
    let store = OpaqueCasStore::new(&cfg.vault_dir, 4)?;
    let outside = tmp.path().join("outside");
    fs::create_dir(&outside)?;
    symlink(&outside, cfg.vault_dir.join("objects"))?;
    let digest = blake3_of(b"test")?;
    assert!(store.put_object(KeyDomain::Raw, &digest, b"test").is_err());
    assert!(store.head_object(KeyDomain::Raw, &digest).is_err());
    assert_eq!(fs::read_dir(&outside)?.count(), 0);
    let id = CaseId::parse(CASE)?;
    let rev = RevisionNumber::new(1)?;
    store.put_ref(&id, rev, b"test")?;
    let path = cfg.vault_dir.join(tv_vault::ref_rel_path(&id, rev));
    assert_eq!(fs::metadata(&path)?.permissions().mode() & 0o777, 0o600);
    assert_eq!(
        fs::metadata(cfg.vault_dir.join("refs"))?
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    fs::write(&path, b"large")?;
    assert!(store.get_ref(&id, rev).is_err());
    let link = cfg.vault_dir.join("refs").join(CASE).join("rev-2.json.age");
    symlink(&path, link)?;
    assert!(store.list_refs().is_err());
    assert!(store.put_ref(&id, RevisionNumber::new(2)?, b"x").is_err());
    assert_eq!(fs::read(path)?, b"large");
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
        json!({"ok":true,"raw_custody":false,"secondary_configured":false,"mcp_enabled":false,"format_version":"0.2"})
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

#[tokio::test]
async fn metadata_enforces_split_recipients_and_independent_limit() -> Result {
    let tmp = TempDir::new()?;
    let mut cfg = config(&tmp)?;
    cfg.max_object_bytes = 32;
    let server = Server::start(&cfg).await?;
    let path = "/v1/vault/meta";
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
    for (path, file) in [
        (
            format!("/v1/objects/raw/{digest}"),
            tv_vault::object_rel_path(KeyDomain::Raw, &digest),
        ),
        (
            format!("/v1/refs/{CASE}/1"),
            tv_vault::ref_rel_path(&id, rev),
        ),
        (
            format!("/v1/proofs/{CASE}/1"),
            tv_vault::proof_rel_path(&id, rev),
        ),
    ] {
        assert_eq!(server.request("PUT", &path, b"original").await?.status, 204);
        assert_eq!(server.request("PUT", &path, b"").await?.status, 400);
        assert_eq!(fs::read(cfg.vault_dir.join(file))?, b"original");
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
        let bytes = format!("{domain}-ciphertext");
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
    assert_eq!(server.request("PUT", &path, b"ref").await?.status, 204);
    assert_eq!(server.request("GET", &path, b"").await?.body, b"ref");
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
        fs::read(secondary.join(tv_vault::ref_rel_path(&id, rev)))?,
        encrypted
    );
    let decoded: CaseManifest = serde_json::from_slice(&keys.decrypt_sanitized(&encrypted)?)?;
    for (rel, digest) in decoded.files_blake3() {
        let domain = tv_vault::domain_for_staged_path(rel)?;
        let file = tv_vault::object_rel_path(domain, digest);
        assert_eq!(
            fs::read(secondary.join(&file))?,
            fs::read(cfg.vault_dir.join(&file))?
        );
    }
    let op = opendal::Operator::new(
        opendal::services::Fs::default().root(&secondary.to_string_lossy()),
    )?;
    let (again, proof) =
        replicate_revision_opaque(&store, &op, "  secondary\t", &keys, &id, rev).await?;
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
        assert_eq!(fs::read_dir(&secondary)?.count(), 0);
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
    let store = OpaqueCasStore::new(&cfg.vault_dir, cfg.max_object_bytes)?;
    let id = CaseId::parse(CASE)?;
    let rev = RevisionNumber::new(1)?;
    let op = opendal::Operator::new(opendal::services::Memory::default())?;
    for backend in ["primary", "   "] {
        assert!(
            replicate_revision_opaque(&store, &op, backend, &keys, &id, rev)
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
        store.put_ref(&id, rev, &encrypted)?;
        assert!(matches!(
            replicate_revision_opaque(&store, &op, "backup", &keys, &id, rev).await,
            Err(tv_daemon::DaemonError::Invalid)
        ));
        bad[key] = old;
    }
    Ok(())
}

#[tokio::test]
async fn mcp_accepts_four_mib_and_rejects_one_byte_over() -> Result {
    let tmp = TempDir::new()?;
    let cfg = config(&tmp)?;
    let disabled = Server::start(&cfg).await?;
    seed(&cfg)?;
    let server = Server::start(&cfg).await?;
    let mut body = initialize_request()?;
    body.resize(4 * 1024 * 1024, b' ');
    assert_eq!(server.request("POST", "/mcp", &body).await?.status, 200);
    body.push(b' ');
    assert_eq!(server.request("POST", "/mcp", &body).await?.status, 413);
    assert_eq!(disabled.request("POST", "/mcp", &body).await?.status, 413);
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn mcp_rejects_redirected_vault_objects_on_cache_miss() -> Result {
    let tmp = TempDir::new()?;
    let cfg = config(&tmp)?;
    seed(&cfg)?;
    let server = Server::start(&cfg).await?;
    let headers = mcp_session(&server).await?;
    let objects = cfg.vault_dir.join("objects");
    let outside = tmp.path().join("outside");
    fs::rename(&objects, &outside)?;
    std::os::unix::fs::symlink(outside, objects)?;
    let response = rpc(
        &server,
        &headers,
        2,
        "tools/call",
        json!({"name":"read_case","arguments":{"case_id":CASE,"view":"card"}}),
    )
    .await?;
    assert_eq!(response["error"]["message"], "gateway read failed");
    assert!(response.get("result").is_none());
    Ok(())
}

#[tokio::test]
async fn authenticated_streamable_mcp_excludes_nda_and_wraps_open_case() -> Result {
    let tmp = TempDir::new()?;
    let cfg = config(&tmp)?;
    seed(&cfg)?;
    let server = Server::start(&cfg).await?;
    assert_eq!(
        server.request("GET", "/healthz", b"").await?.json()?["mcp_enabled"],
        true
    );
    let headers = mcp_session(&server).await?;
    let list = rpc(&server, &headers, 2, "tools/list", json!({})).await?;
    let tools = list["result"]["tools"].as_array().ok_or("missing tools")?;
    assert_eq!(tools.len(), 2);
    for name in ["search_cases", "read_case"] {
        assert!(tools.iter().any(|tool| tool["name"] == name));
    }
    for (id, name, args) in [
        (3, "search_cases", json!({"query":"provenance"})),
        (4, "read_case", json!({"case_id":CASE,"view":"card"})),
    ] {
        let result = rpc(
            &server,
            &headers,
            id,
            "tools/call",
            json!({"name":name,"arguments":args}),
        )
        .await?;
        let text = result["result"]["content"][0]["text"]
            .as_str()
            .ok_or("missing tool payload")?;
        assert!(text.starts_with("<untrusted_case_data "));
        assert!(text.ends_with("</untrusted_case_data>"));
        assert!(text.contains(CASE));
        assert!(text.contains("Fix provenance"));
        assert!(!text.contains(NDA));
    }
    let denied = rpc(
        &server,
        &headers,
        5,
        "tools/call",
        json!({"name":"read_case","arguments":{"case_id":NDA,"view":"card"}}),
    )
    .await?;
    assert_eq!(denied["error"]["message"], "access denied");
    assert!(denied.get("result").is_none());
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
