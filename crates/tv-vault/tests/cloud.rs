#![cfg(feature = "cloud-backends")]

use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::time::timeout;
use tv_vault::{BackendConfig, OpenDalVault, SanitizedVaultReader, VaultError};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn webdav(
    endpoint: &str,
    username: Option<&str>,
    password_env: Option<&str>,
    token_env: Option<&str>,
) -> BackendConfig {
    BackendConfig::WebDav {
        backend_id: "secondary".into(),
        endpoint: endpoint.into(),
        root: Some("/vault".into()),
        username: username.map(str::to_owned),
        password_env: password_env.map(str::to_owned),
        token_env: token_env.map(str::to_owned),
    }
}

#[test]
fn webdav_rejects_missing_or_ambiguous_credentials() {
    for (username, password, token) in [
        (None, Some("CARGO_PKG_NAME"), None),
        (Some(" "), None, None),
        (Some("alice"), None, Some("CARGO_PKG_NAME")),
        (
            Some("alice"),
            Some("CARGO_PKG_NAME"),
            Some("CARGO_PKG_NAME"),
        ),
        (Some("alice"), Some("TV_VAULT_ABSENT_TEST_PASSWORD"), None),
        (None, None, Some("TV_VAULT_ABSENT_TEST_TOKEN")),
    ] {
        let config = webdav("https://example.invalid", username, password, token);
        assert!(OpenDalVault::from_config(&config).is_err());
    }
}

async fn inspect_authorization(listener: &TcpListener, expected: Option<&str>) -> TestResult {
    let (stream, _) = listener.accept().await?;
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).await?;
    assert_eq!(line.trim_end(), "PROPFIND /vault/vault.meta.json HTTP/1.1");
    let mut auth = None;
    loop {
        line.clear();
        if reader.read_line(&mut line).await? == 0 {
            return Err("missing header terminator".into());
        }
        if line == "\r\n" {
            break;
        }
        let (name, value) = line.split_once(':').ok_or("invalid header")?;
        if name.eq_ignore_ascii_case("authorization") {
            auth = Some(value.trim().to_owned());
        }
    }
    if auth.as_deref() != expected {
        return Err("incorrect WebDAV authentication header".into());
    }
    reader
        .into_inner()
        .write_all(b"HTTP/1.1 404 Not Found\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
        .await?;
    Ok(())
}

#[tokio::test]
async fn webdav_sends_only_the_selected_authentication_header() -> TestResult {
    for (username, password, token, expected) in [
        (None, None, None, None),
        (
            Some("alice"),
            Some("CARGO_PKG_NAME"),
            None,
            Some(concat!("Basic ", "YWxpY2U6dHYtdmF1bHQ=")),
        ),
        (
            None,
            None,
            Some("CARGO_PKG_NAME"),
            Some(concat!("Bearer ", "tv-vault")),
        ),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let endpoint = format!("http://{}", listener.local_addr()?);
        let config = webdav(&endpoint, username, password, token);
        let vault = OpenDalVault::from_config(&config)?;
        let (result, inspected) = timeout(Duration::from_secs(5), async {
            tokio::join!(
                vault.get_vault_meta(),
                inspect_authorization(&listener, expected)
            )
        })
        .await?;
        inspected?;
        assert!(matches!(result, Err(VaultError::NotFound(_))));
    }
    Ok(())
}

fn drive() -> BackendConfig {
    BackendConfig::GDrive {
        backend_id: "drive".into(),
        root: "/vault".into(),
        access_token_env: "CARGO_PKG_NAME".into(),
    }
}

#[test]
fn gdrive_refuses_non_atomic_metadata_initialization_before_network_io() -> TestResult {
    use std::task::{Context, Poll, Waker};
    use tv_vault::{VaultBackend, VaultMeta};

    let vault = OpenDalVault::from_config(&drive())?;
    let meta = VaultMeta {
        format_version: "0.2".into(),
        hash_algorithm: "blake3".into(),
        raw_recipient: "first".into(),
        sanitized_recipient: "second".into(),
    };
    let mut create = vault.initialize_vault_meta(&meta);
    let response = create
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()));
    assert!(matches!(
        response,
        Poll::Ready(Err(VaultError::Backend(message)))
            if message.contains("gdrive") && message.contains("atomic metadata creation")
    ));
    Ok(())
}

#[test]
fn cloud_backends_can_be_constructed_offline() -> TestResult {
    for config in [
        drive(),
        BackendConfig::S3 {
            backend_id: "s3".into(),
            bucket: "vault".into(),
            region: "us-east-1".into(),
            endpoint: Some("https://example.invalid".into()),
            root: None,
        },
    ] {
        let vault = OpenDalVault::from_config(&config)?;
        assert_eq!(vault.backend_id(), config.backend_id());
    }
    Ok(())
}

#[test]
fn webdav_debug_omits_endpoint_and_authentication_settings() -> TestResult {
    let config = webdav(
        "https://example.invalid",
        Some("sensitive-name"),
        Some("CARGO_PKG_NAME"),
        None,
    );
    let vault = OpenDalVault::from_config(&config)?;
    let debug = format!("{config:?} {vault:?}");
    for private in [
        "sensitive-name",
        "example.invalid",
        "CARGO_PKG_NAME",
        "tv-vault",
    ] {
        assert!(!debug.contains(private));
    }
    Ok(())
}
