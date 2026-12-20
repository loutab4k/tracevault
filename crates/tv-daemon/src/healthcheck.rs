use std::{
    io::{Read, Write},
    net::{TcpStream, ToSocketAddrs},
    sync::mpsc,
    time::Duration,
};

use axum::http::Uri;
use serde::Deserialize;
use tv_daemon::DaemonError;

const MAX_RESPONSE: u64 = 64 * 1024;

#[derive(Deserialize)]
struct Health {
    ok: bool,
}

fn healthy_response(bytes: &[u8]) -> bool {
    let Some(end) = bytes.windows(4).position(|w| w == b"\r\n\r\n") else {
        return false;
    };
    let Ok(head) = std::str::from_utf8(&bytes[..end]) else {
        return false;
    };
    let body = &bytes[end + 4..];
    let mut lines = head.split("\r\n");
    if lines.next() != Some("HTTP/1.1 200 OK") {
        return false;
    }
    let mut has_length = false;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            return false;
        };
        if name.eq_ignore_ascii_case("transfer-encoding") {
            return false;
        }
        if name.eq_ignore_ascii_case("content-length") {
            if has_length || value.trim().parse::<usize>() != Ok(body.len()) {
                return false;
            }
            has_length = true;
        }
    }
    body.trim_ascii_start().starts_with(b"{")
        && serde_json::from_slice::<Health>(body).is_ok_and(|health| health.ok)
}

fn request(url: &str, timeout: Duration) -> Result<(), DaemonError> {
    let uri = url.parse::<Uri>().map_err(|_| DaemonError::Invalid)?;
    let authority = uri.authority().ok_or(DaemonError::Invalid)?;
    if uri.scheme_str() != Some("http") || authority.as_str().contains('@') || url.contains('#') {
        return Err(DaemonError::Invalid);
    }
    let host = authority.host();
    let port = if host == authority.as_str() {
        80
    } else {
        authority.port_u16().ok_or(DaemonError::Invalid)?
    };
    let target = uri.path_and_query().map_or("/", |path| path.as_str());
    let host = host.trim_matches(['[', ']']);
    let mut stream = (host, port)
        .to_socket_addrs()?
        .find_map(|addr| TcpStream::connect_timeout(&addr, timeout).ok())
        .ok_or(DaemonError::Unavailable)?;
    stream.set_write_timeout(Some(timeout))?;
    stream.set_read_timeout(Some(timeout))?;
    write!(
        stream,
        "GET {target} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\nAccept: application/json\r\n\r\n"
    )?;
    let mut bytes = Vec::new();
    stream.take(MAX_RESPONSE + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_RESPONSE || !healthy_response(&bytes) {
        return Err(DaemonError::Unavailable);
    }
    Ok(())
}

pub(super) fn check(url: String, timeout: Duration) -> Result<(), DaemonError> {
    if timeout.is_zero() {
        return Err(DaemonError::Invalid);
    }
    // Socket timeouts alone do not bound DNS or a peer sending one byte at a time.
    let (tx, rx) = mpsc::sync_channel(1);
    std::thread::Builder::new().spawn(move || {
        let _ = tx.send(request(&url, timeout));
    })?;
    rx.recv_timeout(timeout)
        .map_err(|_| DaemonError::Unavailable)?
}

#[cfg(test)]
mod tests {
    use super::healthy_response;

    #[test]
    fn only_a_success_status_and_a_top_level_boolean_ok_pass() {
        let response = |status: &str, body: &str| {
            let bytes = format!(
                "HTTP/1.1 {status}\r\nX-Decoy: {{\"ok\":true}}\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            healthy_response(bytes.as_bytes())
        };
        assert!(response("200 OK", " \n{ \"other\": 123, \"ok\": true }"));
        assert!(!response("503 Unavailable", r#"{"ok":true}"#));
        for body in [
            "",
            "not JSON",
            "[true]",
            r#"{"ok":false}"#,
            r#"{"ok":"true"}"#,
            r#"{"nested":{"ok":true}}"#,
            r#"{"ok":false,"ok":true}"#,
            r#"{"ok":true} trailing"#,
        ] {
            assert!(!response("200 OK", body), "accepted {body}");
        }
        assert!(!healthy_response(
            b"HTTP/1.1 200 OK\r\nContent-Length: 42\r\n\r\n{\"ok\":true}"
        ));
        assert!(!healthy_response(
            b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nContent-Length: 11\r\n\r\n{\"ok\":true}"
        ));
    }
}
