use std::io::Write;
use std::process::Command;

use tempfile::{NamedTempFile, TempDir};
use tokio::net::TcpSocket;
use tv_vault::blake3_of;

use crate::{
    CASE, Result, TOKEN, config, seed,
    support::{Server, initialize_request},
};

const DAEMON: &str = env!("CARGO_BIN_EXE_tracevaultd");
const WRITER: &str = "9876543210abcdef9876543210abcdef";
const LEGACY: &str = "abcdef0123456789abcdef0123456789";

fn token_file(token: &str) -> Result<NamedTempFile> {
    let mut file = NamedTempFile::new()?;
    file.write_all(token.as_bytes())?;
    Ok(file)
}

fn daemon(tmp: &TempDir) -> Command {
    let mut command = Command::new(DAEMON);
    command
        .env_remove("RUST_LOG")
        .env("TRACEVAULTD_TOKEN", LEGACY)
        .arg("--vault-home")
        .arg(tmp.path());
    command
}

#[tokio::test]
async fn scoped_file_tokens_never_cross_routes_or_fall_back_to_legacy() -> Result {
    let tmp = TempDir::new()?;
    seed(&config(&tmp)?)?;
    let write = token_file(&format!("{WRITER}\n"))?;
    let read = token_file(&format!("{TOKEN}\r\n"))?;
    let (server, line) = Server::launch(
        daemon(&tmp)
            .env("RUST_LOG", "trace")
            .arg("--write-token-file")
            .arg(write.path())
            .arg("--mcp-read-token-file")
            .arg(read.path()),
    )?;
    assert!(line.contains("mcp_enabled=true"));
    assert!(line.contains("secondary_configured=false"));
    assert!(line.contains("token_mode=scoped"));
    for secret in [WRITER, TOKEN, LEGACY] {
        assert!(!line.contains(secret));
    }
    let mut request: serde_json::Value = serde_json::from_slice(&initialize_request()?)?;
    request["params"]["clientInfo"]["name"] = TOKEN.into();
    let init = serde_json::to_vec(&request)?;
    assert_eq!(server.request("POST", "/mcp", &init).await?.status, 200);
    let writer = format!("Authorization: Bearer {WRITER}\r\n");
    assert_eq!(
        server.send("POST", "/mcp", &writer, &init).await?.status,
        403
    );
    assert_eq!(
        server.send("GET", "/v1/refs", &writer, b"").await?.status,
        200
    );
    let object = format!("/v1/objects/raw/{}", blake3_of(b"scoped")?);
    let bytes = b"age-encryption.org/v1\nsample";
    for (method, path) in [
        ("GET", &object),
        ("HEAD", &object),
        ("DELETE", &object),
        ("OPTIONS", &object),
        ("PUT", &object),
        ("PUT", &format!("/v1/refs/{CASE}/1")),
        ("POST", &format!("/v1/replicate/{CASE}/1")),
        ("GET", &"/v1/unknown".to_owned()),
    ] {
        assert_eq!(server.request(method, path, b"").await?.status, 403);
        assert_eq!(server.send(method, path, "", b"").await?.status, 401);
    }
    for path in ["/mcp", &object] {
        for token in [LEGACY, "bad"] {
            let header = format!("Authorization: Bearer {token}\r\n");
            assert_eq!(server.send("GET", path, &header, b"").await?.status, 401);
        }
    }
    assert_eq!(
        server.send("PUT", &object, &writer, bytes).await?.status,
        204
    );
    assert_eq!(server.send("GET", &object, &writer, b"").await?.body, bytes);
    let tail = server.finish_logs()?;
    for secret in [WRITER, TOKEN, LEGACY] {
        assert!(!tail.contains(secret));
    }
    Ok(())
}

#[tokio::test]
async fn env_tokens_isolate_each_scope_and_legacy_file_allows_both() -> Result {
    let tmp = TempDir::new()?;
    seed(&config(&tmp)?)?;
    for (flag, cas, mcp) in [
        ("", 200, 200),
        ("--write-token-env", 200, 403),
        ("--mcp-read-token-env", 403, 200),
        ("--auth-token-env", 200, 200),
        ("--auth-token-file", 200, 200),
    ] {
        let file = token_file(TOKEN)?;
        let mut cmd = daemon(&tmp);
        match flag {
            "" => cmd.env("TRACEVAULTD_TOKEN", TOKEN),
            "--auth-token-file" => cmd.arg(flag).arg(file.path()),
            _ => cmd.env("TEST_TOKEN", TOKEN).arg(flag).arg("TEST_TOKEN"),
        };
        let (server, _) = Server::launch(&mut cmd)?;
        assert_eq!(server.request("GET", "/v1/refs", b"").await?.status, cas);
        assert_eq!(
            server
                .request("POST", "/mcp", &initialize_request()?)
                .await?
                .status,
            mcp
        );
    }
    Ok(())
}

fn rejects(cmd: &mut Command, code: i32) -> Result {
    // A mistakenly accepted configuration must fail to bind instead of hanging the test.
    let occupied = std::net::TcpListener::bind("127.0.0.1:0")?;
    let result = cmd
        .arg("--bind")
        .arg(occupied.local_addr()?.to_string())
        .output()?;
    assert_eq!(result.status.code(), Some(code));
    assert_eq!(result.stdout.len(), 0);
    let message = std::str::from_utf8(&result.stderr)?;
    assert!(!message.contains(TOKEN) && !message.contains(LEGACY));
    if code == 1 {
        assert_eq!(
            message.trim(),
            "tracevaultd: invalid bearer token configuration"
        );
    } else {
        assert!(message.contains("cannot be used with"));
    }
    Ok(())
}

#[test]
fn rejects_insecure_and_ambiguous_token_sources() -> Result {
    let tmp = TempDir::new()?;
    let token = token_file(TOKEN)?;
    for invalid in [
        TOKEN[..31].to_owned(),
        "x".repeat(4097),
        format!("{TOKEN} "),
        format!("x\n{TOKEN}"),
        format!("{TOKEN}\u{7f}"),
        format!("{TOKEN}\u{a0}"),
    ] {
        let file = token_file(&invalid)?;
        rejects(daemon(&tmp).arg("--auth-token-file").arg(file.path()), 1)?;
    }
    for (env, file) in [
        ("--auth-token-env", "--auth-token-file"),
        ("--auth-token-env", "--write-token-file"),
        ("--write-token-env", "--write-token-file"),
        ("--mcp-read-token-env", "--mcp-read-token-file"),
        ("--mcp-read-token-env", "--auth-token-file"),
    ] {
        rejects(
            daemon(&tmp)
                .env("TEST_TOKEN", TOKEN)
                .args([env, "TEST_TOKEN", file])
                .arg(token.path()),
            2,
        )?;
    }
    rejects(
        daemon(&tmp)
            .env("TEST_TOKEN", TOKEN)
            .args(["--mcp-read-token-env", "TEST_TOKEN", "--write-token-file"])
            .arg(token.path()),
        1,
    )?;
    rejects(
        daemon(&tmp)
            .env_remove("MISSING_TOKEN")
            .args(["--write-token-env", "MISSING_TOKEN"]),
        1,
    )?;
    rejects(daemon(&tmp).arg("--auth-token-file").arg(tmp.path()), 1)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let alias = tmp.path().join("link");
        symlink(token.path(), &alias)?;
        rejects(daemon(&tmp).arg("--auth-token-file").arg(alias), 1)?;
        for mode in [0o640, 0o601] {
            std::fs::set_permissions(token.path(), std::fs::Permissions::from_mode(mode))?;
            rejects(daemon(&tmp).arg("--auth-token-file").arg(token.path()), 1)?;
        }
        let private = token_file(TOKEN)?;
        std::fs::hard_link(private.path(), tmp.path().join("hard-link"))?;
        rejects(daemon(&tmp).arg("--auth-token-file").arg(private.path()), 1)?;
    }
    Ok(())
}

#[tokio::test]
async fn token_file_limit_includes_line_endings() -> Result {
    let tmp = TempDir::new()?;
    let secret = "z".repeat(4094);
    let valid = token_file(&format!("{secret}\r\n"))?;
    let (server, line) = Server::launch(daemon(&tmp).arg("--auth-token-file").arg(valid.path()))?;
    assert!(line.contains("token_mode=legacy"));
    assert!(!line.contains(&secret));
    let header = format!("Authorization: Bearer {secret}\r\n");
    assert_eq!(
        server.send("GET", "/v1/refs", &header, b"").await?.status,
        200
    );
    let large = token_file(&format!("{secret}z\r\n"))?;
    rejects(daemon(&tmp).arg("--auth-token-file").arg(large.path()), 1)?;
    Ok(())
}

async fn probe(addr: std::net::SocketAddr) -> Result<i32> {
    let output = tokio::task::spawn_blocking(move || {
        Command::new(DAEMON)
            .env_remove("TRACEVAULTD_TOKEN")
            .args(["healthcheck", "--timeout-secs", "2", "--url"])
            .arg(format!("http://{addr}/healthz"))
            .output()
    })
    .await??;
    output
        .status
        .code()
        .ok_or_else(|| "healthcheck did not exit normally".into())
}

#[tokio::test]
async fn healthcheck_reports_live_and_closed_ports_without_credentials() -> Result {
    let tmp = TempDir::new()?;
    let server = Server::start(&config(&tmp)?).await?;
    assert_eq!(probe(server.addr).await?, 0);
    let closed = TcpSocket::new_v4()?;
    closed.bind("127.0.0.1:0".parse()?)?;
    assert_eq!(probe(closed.local_addr()?).await?, 1);
    Ok(())
}
