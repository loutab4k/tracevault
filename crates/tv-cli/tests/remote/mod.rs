use std::fs;
use std::io::Write;
use std::time::Duration;

use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::time::timeout;

use super::{CliFixture, TestResult};

const CREDENTIAL: &str = concat!("private-", "fixture-credential");

fn credentials(cli: &CliFixture) -> TestResult {
    let mut options = fs::OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .create_new(true)
        .write(true)
        .open(cli.path("home/secret"))?;
    writeln!(file, "{CREDENTIAL}")?;
    Ok(())
}

async fn metadata(listener: &TcpListener, status: &str, body: &str) -> TestResult {
    let (stream, _) = listener.accept().await?;
    let mut client = BufReader::new(stream);
    let mut line = String::new();
    client.read_line(&mut line).await?;
    assert!(line.starts_with("GET /archive/v1/vault/meta HTTP/"));
    let mut authenticated = false;
    loop {
        line.clear();
        if client.read_line(&mut line).await? == 0 || line == "\r\n" {
            break;
        }
        if let Some((header, value)) = line.split_once(':')
            && header.eq_ignore_ascii_case("authorization")
        {
            authenticated = value.trim() == format!("Bearer {CREDENTIAL}");
        }
    }
    let reply = format!(
        "HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    client.write_all(reply.as_bytes()).await?;
    assert!(authenticated);
    Ok(())
}

#[tokio::test]
async fn http_config_resolves_relative_credentials_and_keeps_failures_private() -> TestResult {
    let cli = CliFixture::new()?;
    let meta = cli.run(&["init", "--json"], 0)?;
    credentials(&cli)?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}/archive", listener.local_addr()?);
    fs::write(
        cli.path("home/config.toml"),
        format!("backend = 'http'\nurl = '{url}'\ntoken_file = 'secret'"),
    )?;
    let home = cli.path("home");
    let path = home.to_str().ok_or("invalid path")?;
    for (status, body, code) in [
        ("200 OK", meta.as_str(), 0),
        ("401 Unauthorized", CREDENTIAL, 1),
    ] {
        let (server, result) = timeout(Duration::from_secs(8), async {
            tokio::join!(
                metadata(&listener, status, body),
                tv_cli::run_from_args(["tracevault", "--vault-home", path, "--json", "init"])
            )
        })
        .await?;
        server?;
        assert_eq!(result.exit_code, code);
        assert!(!result.stdout.contains(CREDENTIAL));
        assert!(!result.stderr.contains(CREDENTIAL));
        if code == 0 {
            assert_eq!(
                serde_json::from_str::<Value>(&meta)?,
                serde_json::from_str::<Value>(&result.stdout)?
            );
        } else {
            assert_eq!(result.stdout, "");
            let error: Value = serde_json::from_str(&result.stderr)?;
            assert!(error["error"].as_str().is_some_and(|s| s.contains("401")));
        }
    }
    let error = cli.run(&["init", "--vault-url", "http://127.0.0.1:1"], 2)?;
    assert!(error.contains("token source"));
    assert_eq!(
        cli.json(&["init", "--vault-dir", "home/vault"])?,
        serde_json::from_str::<Value>(&meta)?
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn bearer_files_must_be_private_regular_files_without_linked_ancestors() -> TestResult {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let cli = CliFixture::new()?;
    fs::create_dir(cli.path("home"))?;
    credentials(&cli)?;
    let key = cli.path("home/secret");
    let check = |path: &str| -> TestResult {
        let msg = cli.run(
            &[
                "init",
                "--vault-url",
                "http://127.0.0.1:1",
                "--vault-token-file",
                path,
            ],
            2,
        )?;
        assert!(!msg.contains(CREDENTIAL) && msg.contains("token file"));
        assert!(!cli.path("home/keys").exists());
        Ok(())
    };
    symlink("home/secret", cli.path("redirect"))?;
    check("redirect")?;
    symlink("home", cli.path("linked"))?;
    check("linked/secret")?;
    fs::set_permissions(&key, fs::Permissions::from_mode(0o644))?;
    check("home/secret")?;
    fs::set_permissions(&key, fs::Permissions::from_mode(0o600))?;
    fs::hard_link(&key, cli.path("hard-link"))?;
    check("hard-link")?;
    Ok(())
}
