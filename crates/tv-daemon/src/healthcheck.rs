use std::{
    io::{ErrorKind, Read, Write},
    net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs},
    sync::mpsc,
    time::{Duration, Instant},
};

use axum::http::Uri;
use serde::Deserialize;
use tv_daemon::DaemonError;

const MAX_RESPONSE: usize = 64 * 1024;

#[derive(Deserialize)]
struct Health {
    ok: bool,
}

enum ResponseFraming {
    Unframed,
    ContentLength(usize),
}

fn is_ok_status_line(line: &str) -> bool {
    let Some((version, rest)) = line.split_once(' ') else {
        return false;
    };
    if !matches!(version, "HTTP/1.0" | "HTTP/1.1") {
        return false;
    }
    match rest.split_once(' ') {
        Some((code, reason)) => {
            code == "200"
                && reason
                    .bytes()
                    .all(|byte| byte == b'\t' || (byte >= 0x20 && byte != 0x7f))
        }
        None => rest == "200",
    }
}

fn is_valid_header_name(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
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
    if !lines.next().is_some_and(is_ok_status_line) {
        return false;
    }
    let mut framing = ResponseFraming::Unframed;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            return false;
        };
        if !is_valid_header_name(name) {
            return false;
        }
        if name.eq_ignore_ascii_case("transfer-encoding") {
            return false;
        }
        if name.eq_ignore_ascii_case("content-length") {
            if matches!(framing, ResponseFraming::ContentLength(_)) {
                return false;
            }
            let Ok(length) = value.trim().parse::<usize>() else {
                return false;
            };
            framing = ResponseFraming::ContentLength(length);
        }
    }
    if let ResponseFraming::ContentLength(expected) = framing
        && body.len() != expected
    {
        return false;
    }
    body.trim_ascii_start().starts_with(b"{")
        && serde_json::from_slice::<Health>(body).is_ok_and(|health| health.ok)
}

fn remaining_time(deadline: Instant) -> Result<Duration, DaemonError> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|remaining| !remaining.is_zero())
        .ok_or(DaemonError::Unavailable)
}

fn resolve_addrs(host: &str, port: u16, deadline: Instant) -> Result<Vec<SocketAddr>, DaemonError> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let remaining = remaining_time(deadline)?;
    let (tx, rx) = mpsc::sync_channel(1);
    let owned_host = host.to_owned();
    std::thread::Builder::new()
        .name("tracevaultd-healthcheck-dns".into())
        .spawn(move || {
            let result = (owned_host.as_str(), port)
                .to_socket_addrs()
                .map(Iterator::collect::<Vec<_>>);
            let _ = tx.send(result);
        })?;
    match rx.recv_timeout(remaining) {
        Ok(Ok(addrs)) => Ok(addrs),
        Ok(Err(err)) => Err(DaemonError::Io(err)),
        Err(_) => Err(DaemonError::Unavailable),
    }
}

fn write_all_with_deadline(
    stream: &mut TcpStream,
    mut buf: &[u8],
    deadline: Instant,
) -> Result<(), DaemonError> {
    while !buf.is_empty() {
        stream.set_write_timeout(Some(remaining_time(deadline)?))?;
        match stream.write(buf) {
            Ok(0) => return Err(DaemonError::Unavailable),
            Ok(written) => buf = &buf[written..],
            Err(err) if err.kind() == ErrorKind::Interrupted => {}
            Err(_) => return Err(DaemonError::Unavailable),
        }
    }
    Ok(())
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
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or(DaemonError::Invalid)?;
    let mut stream = None;
    for addr in resolve_addrs(host, port, deadline)? {
        let remaining = remaining_time(deadline)?;
        if let Ok(connected) = TcpStream::connect_timeout(&addr, remaining) {
            stream = Some(connected);
            break;
        }
    }
    let mut stream = stream.ok_or(DaemonError::Unavailable)?;
    let raw_request = format!(
        "GET {target} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\nAccept: application/json\r\n\r\n"
    );
    write_all_with_deadline(&mut stream, raw_request.as_bytes(), deadline)?;
    let mut bytes = Vec::new();
    let mut buf = [0_u8; 4096];
    loop {
        stream.set_read_timeout(Some(remaining_time(deadline)?))?;
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(read) => {
                if read > MAX_RESPONSE.saturating_sub(bytes.len()) {
                    return Err(DaemonError::Unavailable);
                }
                bytes.extend_from_slice(&buf[..read]);
            }
            Err(err) if err.kind() == ErrorKind::Interrupted => {}
            Err(_) => return Err(DaemonError::Unavailable),
        }
    }
    if !healthy_response(&bytes) {
        return Err(DaemonError::Unavailable);
    }
    Ok(())
}

pub(super) fn check(url: &str, timeout: Duration) -> Result<(), DaemonError> {
    if timeout.is_zero() {
        return Err(DaemonError::Invalid);
    }
    request(url, timeout)
}

#[cfg(test)]
mod tests {
    use std::{
        io::{Read, Write},
        net::TcpListener,
        sync::mpsc,
        time::{Duration, Instant},
    };

    use tv_daemon::DaemonError;

    use super::{MAX_RESPONSE, check, healthy_response};

    #[test]
    fn only_a_success_status_and_a_top_level_boolean_ok_pass() {
        let response = |version: &str, status: &str, body: &str| {
            let bytes = format!(
                "{version} {status}\r\nX-Decoy: {{\"ok\":true}}\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            healthy_response(bytes.as_bytes())
        };
        assert!(response(
            "HTTP/1.1",
            "200 OK",
            " \n{ \"other\": 123, \"ok\": true }"
        ));
        assert!(response("HTTP/1.1", "200", r#"{"ok":true}"#));
        assert!(response("HTTP/1.0", "200 OK", r#"{"ok":true}"#));
        assert!(response("HTTP/1.0", "200", r#"{"ok":true}"#));
        assert!(!response("HTTP/1.1", "2000 OK", r#"{"ok":true}"#));
        assert!(!response("HTTP/1.1", "2000", r#"{"ok":true}"#));
        assert!(!response("HTTP/1.0", "404 Not Found", r#"{"ok":true}"#));
        assert!(!response("HTTP/1.1", "503 Unavailable", r#"{"ok":true}"#));
        assert!(!response("HTTP/2", "200 OK", r#"{"ok":true}"#));
        assert!(!response("HTTP/1.1", "200\rOK", r#"{"ok":true}"#));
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
            assert!(!response("HTTP/1.1", "200 OK", body), "accepted {body}");
        }
        assert!(healthy_response(b"HTTP/1.0 200 OK\r\n\r\n{\"ok\":true}"));
        assert!(!healthy_response(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{\"ok\":true}"
        ));
        assert!(!healthy_response(
            b"HTTP/1.1 200 OK\r\nContent-Length: 42\r\n\r\n{\"ok\":true}"
        ));
        assert!(!healthy_response(
            b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nContent-Length: 11\r\n\r\n{\"ok\":true}"
        ));
        assert!(!healthy_response(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding : chunked\r\n\r\n{\"ok\":true}"
        ));
        assert!(!healthy_response(
            b"HTTP/1.1 200 OK\r\n Content-Length: 999\r\n\r\n{\"ok\":true}"
        ));
        assert!(!healthy_response(
            b"HTTP/1.1 200 OK\r\nX-Bad\tName: 1\r\n\r\n{\"ok\":true}"
        ));
        assert!(!healthy_response(
            b"HTTP/1.1 200 OK\r\n: empty\r\n\r\n{\"ok\":true}"
        ));
    }

    #[test]
    fn check_accepts_http_1_0_ok_response() -> Result<(), Box<dyn std::error::Error>> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        let server = std::thread::spawn(move || -> std::io::Result<()> {
            let (mut stream, _) = listener.accept()?;
            let mut req = [0_u8; 512];
            let _ = stream.read(&mut req)?;
            stream.write_all(b"HTTP/1.0 200 OK\r\n\r\n{\"ok\":true}")?;
            Ok(())
        });

        let result = check(&format!("http://{addr}/healthz"), Duration::from_secs(1));
        server
            .join()
            .map_err(|_| std::io::Error::other("server thread panicked"))??;
        result?;
        Ok(())
    }

    #[test]
    fn check_times_out_promptly_on_stalled_server() -> Result<(), Box<dyn std::error::Error>> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        let (done_tx, done_rx) = mpsc::channel::<()>();
        let server = std::thread::spawn(move || -> std::io::Result<()> {
            let (_stream, _) = listener.accept()?;
            let _ = done_rx.recv();
            Ok(())
        });

        let start = Instant::now();
        let result = check(
            &format!("http://{addr}/healthz"),
            Duration::from_millis(200),
        );
        let elapsed = start.elapsed();
        let _ = done_tx.send(());
        server
            .join()
            .map_err(|_| std::io::Error::other("server thread panicked"))??;

        assert!(matches!(result, Err(DaemonError::Unavailable)));
        assert!(elapsed < Duration::from_secs(1), "took {elapsed:?}");
        Ok(())
    }

    #[test]
    fn check_rejects_oversized_response() -> Result<(), Box<dyn std::error::Error>> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        let (done_tx, done_rx) = mpsc::channel::<()>();
        let server = std::thread::spawn(move || -> std::io::Result<()> {
            let (mut stream, _) = listener.accept()?;
            let mut req = [0_u8; 512];
            let _ = stream.read(&mut req)?;
            let mut body = vec![b' '; MAX_RESPONSE + 1];
            body.extend_from_slice(br#"{"ok":true}"#);
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\n\r\n");
            let _ = stream.write_all(&body);
            let _ = done_rx.recv();
            Ok(())
        });

        let result = check(&format!("http://{addr}/healthz"), Duration::from_secs(1));
        let _ = done_tx.send(());
        server
            .join()
            .map_err(|_| std::io::Error::other("server thread panicked"))??;

        assert!(matches!(result, Err(DaemonError::Unavailable)));
        Ok(())
    }
}
