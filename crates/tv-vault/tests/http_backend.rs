#![cfg(feature = "remote-http")]

use std::io;
use std::time::Duration;

use bytes::Bytes;
use secrecy::SecretString;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::time::timeout;
use tv_spec::{CaseId, KeyDomain, RevisionNumber};
use tv_vault::{
    BackendHealthStatus, HttpVaultBackend, SanitizedVaultReader, VaultBackend, VaultError,
    VaultMeta, blake3_of,
};
use url::Url;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const TOKEN: &str = concat!("loopback-", "token-fixture");
const ID: &str = "2026-12-03_t3_10483c2e";
const NO_CONTENT: &[u8] = b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n";

struct Server {
    listener: TcpListener,
    vault: HttpVaultBackend,
}

impl Server {
    async fn start() -> TestResult<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let url = Url::parse(&format!("http://{}/namespace///", listener.local_addr()?))?;
        let vault =
            HttpVaultBackend::new(url, SecretString::from(TOKEN))?.with_backend_id("remote");
        Ok(Self { listener, vault })
    }

    async fn respond(&self, expected: &str, response: &[u8]) -> TestResult<Vec<u8>> {
        let (stream, _) = self.listener.accept().await?;
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        reader.read_line(&mut line).await?;
        assert_eq!(line.trim_end(), format!("{expected} HTTP/1.1"));
        let mut len = 0;
        let mut auth_count = 0;
        let mut content_type = None;
        loop {
            line.clear();
            if reader.read_line(&mut line).await? == 0 {
                return Err("missing header terminator".into());
            }
            if line == "\r\n" {
                break;
            }
            let (name, value) = line.split_once(':').ok_or("invalid header")?;
            match name.to_ascii_lowercase().as_str() {
                "authorization" => {
                    if value.trim() != format!("Bearer {TOKEN}") {
                        return Err("incorrect bearer header".into());
                    }
                    auth_count += 1;
                }
                "content-length" => len = value.trim().parse::<usize>()?,
                "content-type" => content_type = Some(value.trim().to_owned()),
                _ => {}
            }
        }
        assert_eq!(auth_count, 1);
        assert!(len < 64 * 1024);
        if expected.starts_with("PUT ") {
            let kind = if expected.contains("/proofs/") || expected.ends_with("/meta") {
                "application/json"
            } else {
                "application/octet-stream"
            };
            assert_eq!(content_type.as_deref(), Some(kind));
        }
        let mut body = vec![0; len];
        reader.read_exact(&mut body).await?;
        let mut stream = reader.into_inner();
        if let Err(e) = stream.write_all(response).await
            && !matches!(
                e.kind(),
                io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
            )
        {
            return Err(e.into());
        }
        Ok(body)
    }

    async fn exchange<T>(
        &self,
        expected: &str,
        response: &[u8],
        action: impl Future<Output = Result<T, VaultError>>,
    ) -> TestResult<(Result<T, VaultError>, Vec<u8>)> {
        let (reply, body) = timeout(Duration::from_secs(5), async {
            tokio::join!(action, self.respond(expected, response))
        })
        .await
        .map_err(|_| format!("timed out waiting for {expected}"))?;
        Ok((reply, body?))
    }
}

fn ok(bytes: &[u8]) -> Vec<u8> {
    let mut response = format!(
        "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
        bytes.len()
    )
    .into_bytes();
    response.extend(bytes);
    response
}

#[tokio::test]
async fn authenticated_health_and_metadata_preserve_the_base_path() -> TestResult {
    let server = Server::start().await?;
    let vault = &server.vault;
    let (health, _) = server
        .exchange(
            "GET /namespace/healthz",
            &ok(br#"{"ok":true,"format_version":"0.2"}"#),
            vault.health_check(),
        )
        .await?;
    let health = health?;
    assert!(health.reachable);
    assert_eq!(health.status, BackendHealthStatus::Ready);
    assert_eq!(health.backend_id, "remote");
    let meta = VaultMeta {
        format_version: "0.2".into(),
        hash_algorithm: "blake3".into(),
        raw_recipient: "raw-recipient".into(),
        sanitized_recipient: "sanitized-recipient".into(),
    };
    let (put, body) = server
        .exchange(
            "PUT /namespace/v1/vault/meta",
            NO_CONTENT,
            vault.put_vault_meta(&meta),
        )
        .await?;
    put?;
    assert_eq!(serde_json::from_slice::<VaultMeta>(&body)?, meta);
    let (get, _) = server
        .exchange(
            "GET /namespace/v1/vault/meta",
            &ok(&body),
            vault.get_vault_meta(),
        )
        .await?;
    assert_eq!(get?, meta);
    Ok(())
}

#[tokio::test]
async fn raw_and_sanitized_object_routes_use_ciphertext_and_head_lengths() -> TestResult {
    let server = Server::start().await?;
    let vault = &server.vault;
    let data = Bytes::from_static(b"\x00\xffopaque\r\n");
    let digest = blake3_of(b"content")?;
    for (domain, name) in [(KeyDomain::Raw, "raw"), (KeyDomain::Sanitized, "sanitized")] {
        let path = format!("/namespace/v1/objects/{name}/{}", digest.as_str());
        let (put, sent) = server
            .exchange(
                &format!("PUT {path}"),
                NO_CONTENT,
                vault.put_object(domain, &digest, data.clone()),
            )
            .await?;
        put?;
        assert_eq!(sent, data);
        let (head, _) = server
            .exchange(
                &format!("HEAD {path}"),
                b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 87\r\n\r\n",
                vault.head_object(domain, &digest),
            )
            .await?;
        assert_eq!(head?, Some(87));
        let (get, _) = server
            .exchange(
                &format!("GET {path}"),
                &ok(&data),
                vault.get_object(domain, &digest),
            )
            .await?;
        assert_eq!(get?, data);
    }
    let missing = b"HTTP/1.1 404 Not Found\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
    let (head, _) = server
        .exchange(
            &format!("HEAD /namespace/v1/objects/sanitized/{}", digest.as_str()),
            missing,
            vault.head_sanitized_object(&digest),
        )
        .await?;
    assert_eq!(head?, None);
    Ok(())
}

#[tokio::test]
async fn refs_are_typed_sorted_filtered_and_proofs_are_json() -> TestResult {
    let server = Server::start().await?;
    let vault = &server.vault;
    let id = CaseId::parse(ID)?;
    let rev = RevisionNumber::new(1)?;
    let refs = serde_json::json!([
        {"case_id": ID, "revision": 3},
        {"case_id": "2026-12-03_t3_10483c2f", "revision": 2},
        {"case_id": ID, "revision": 1}
    ]);
    let (entries, _) = server
        .exchange(
            "GET /namespace/v1/refs",
            &ok(&serde_json::to_vec(&refs)?),
            vault.list_refs(Some(&id)),
        )
        .await?;
    let revisions: Vec<_> = entries?.into_iter().map(|key| key.revision.get()).collect();
    assert_eq!(revisions, [1, 3]);
    let data = Bytes::from_static(b"opaque ref");
    let (put, sent) = server
        .exchange(
            &format!("PUT /namespace/v1/refs/{id}/1"),
            &ok(b""),
            vault.put_ref(&id, rev, data.clone()),
        )
        .await?;
    put?;
    assert_eq!(sent, data);
    let (get, _) = server
        .exchange(
            &format!("GET /namespace/v1/refs/{id}/1"),
            &ok(&data),
            vault.get_ref(&id, rev),
        )
        .await?;
    assert_eq!(get?, data);
    let proof = Bytes::from_static(br#"{"verified_files":1}"#);
    let (put, sent) = server
        .exchange(
            &format!("PUT /namespace/v1/proofs/{id}/1"),
            NO_CONTENT,
            vault.put_proof(&id, rev, proof.clone()),
        )
        .await?;
    put?;
    assert_eq!(sent, proof);
    Ok(())
}

#[tokio::test]
async fn errors_redact_tokens_and_refuse_redirects() -> TestResult {
    let server = Server::start().await?;
    assert!(!format!("{:?}", server.vault).contains(TOKEN));
    let vault = server
        .vault
        .clone()
        .with_timeout(Duration::from_millis(500));
    for status in [401, 403, 404, 409, 302, 500] {
        let response = format!(
            "HTTP/1.1 {status} Error\r\nConnection: close\r\nLocation: /leak\r\nContent-Length: {}\r\n\r\n{TOKEN}",
            TOKEN.len()
        );
        let (result, _) = server
            .exchange(
                "GET /namespace/v1/vault/meta",
                response.as_bytes(),
                vault.get_vault_meta(),
            )
            .await?;
        let error = result.err().ok_or("unexpected success")?;
        assert!(!format!("{error:?} {error}").contains(TOKEN));
        match status {
            401 | 403 => assert!(error.to_string().contains("authorization")),
            404 => assert!(matches!(error, VaultError::NotFound(_))),
            409 => assert!(matches!(error, VaultError::Conflict(_))),
            _ => assert!(error.to_string().contains(&status.to_string())),
        }
    }
    Ok(())
}

#[tokio::test]
async fn caps_reject_large_lengths_and_streamed_bodies_and_timeout_is_enforced() -> TestResult {
    let server = Server::start().await?;
    let vault = &server.vault;
    let huge = b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 268435457\r\n\r\n";
    let (result, _) = server
        .exchange("GET /namespace/v1/refs", huge, vault.list_refs(None))
        .await?;
    assert!(result.err().is_some_and(|e| e.to_string().contains("cap")));
    let mut response =
        b"HTTP/1.1 200 OK\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n100000\r\n"
            .to_vec();
    response.extend(vec![b' '; 1024 * 1024]);
    response.extend(b"\r\n1\r\nx\r\n0\r\n\r\n");
    let (result, _) = server
        .exchange(
            "GET /namespace/v1/vault/meta",
            &response,
            vault.get_vault_meta(),
        )
        .await?;
    assert!(result.err().is_some_and(|e| e.to_string().contains("cap")));
    let slow = vault.clone().with_timeout(Duration::from_millis(35));
    let result = timeout(Duration::from_secs(2), slow.health_check()).await?;
    assert!(
        result
            .err()
            .is_some_and(|e| e.to_string().contains("timed out"))
    );
    Ok(())
}

#[test]
fn rejects_ambiguous_urls_and_invalid_credentials_before_io() -> TestResult {
    for base in [
        "file:///tmp",
        "ftp://localhost",
        "https://u@localhost",
        "http://localhost/?x",
        "http://localhost/#x",
    ] {
        assert!(HttpVaultBackend::new(Url::parse(base)?, SecretString::from(TOKEN)).is_err());
    }
    for token in ["", " ", "two words", "a\r\nx: y"] {
        assert!(
            HttpVaultBackend::new(Url::parse("https://localhost")?, SecretString::from(token))
                .is_err()
        );
    }
    Ok(())
}

#[tokio::test]
async fn aliases_of_one_http_endpoint_are_rejected_before_io() -> TestResult {
    use tv_vault::{AgeSanitizedKeyRing, replicate_revision_opaque};

    let server = Server::start().await?;
    let same = Url::parse(&format!(
        "http://{}/namespace",
        server.listener.local_addr()?
    ))?;
    let second =
        HttpVaultBackend::new(same, SecretString::from("other"))?.with_backend_id("backup");
    let keys = AgeSanitizedKeyRing::generate();
    let id = CaseId::parse(ID)?;
    let result = timeout(
        Duration::from_secs(2),
        replicate_revision_opaque(
            &server.vault,
            &second,
            &keys,
            &id,
            RevisionNumber::new(1)?,
            "backup",
        ),
    )
    .await?;
    assert!(matches!(result, Err(VaultError::Conflict(_))));
    Ok(())
}

#[tokio::test]
async fn successful_no_content_responses_need_no_json_body() -> TestResult {
    let server = Server::start().await?;
    let (health, _) = server
        .exchange(
            "GET /namespace/healthz",
            NO_CONTENT,
            server.vault.health_check(),
        )
        .await?;
    assert!(health?.reachable);
    let (refs, _) = server
        .exchange(
            "GET /namespace/v1/refs",
            NO_CONTENT,
            server.vault.list_refs(None),
        )
        .await?;
    assert_eq!(refs?, Vec::new());
    let (malformed, _) = server
        .exchange(
            "GET /namespace/v1/refs",
            &ok(b""),
            server.vault.list_refs(None),
        )
        .await?;
    assert!(malformed.is_err());
    let (malformed, _) = server
        .exchange(
            "GET /namespace/healthz",
            &ok(b""),
            server.vault.health_check(),
        )
        .await?;
    assert!(malformed.is_err());
    Ok(())
}
