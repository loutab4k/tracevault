use std::io::{BufRead, BufReader, Read};
use std::net::SocketAddr;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use tv_daemon::{DaemonConfig, DaemonState, build_router};

use super::{Result, TOKEN};

pub(super) struct Response {
    pub(super) status: u16,
    pub(super) headers: String,
    pub(super) body: Vec<u8>,
}

impl Response {
    pub(super) fn json(&self) -> Result<Value> {
        Ok(serde_json::from_slice(&self.body)?)
    }
}

pub(super) struct Server {
    pub(super) addr: SocketAddr,
    running: Running,
}

enum Running {
    Task(tokio::task::JoinHandle<std::io::Result<()>>),
    Process(
        Child,
        Option<std::thread::JoinHandle<std::io::Result<String>>>,
    ),
}

impl Drop for Running {
    fn drop(&mut self) {
        match self {
            Self::Task(task) => task.abort(),
            Self::Process(child, logs) => {
                let _ = child.kill();
                let _ = child.wait();
                if let Some(handle) = logs.take() {
                    let _ = handle.join();
                }
            }
        }
    }
}

impl Server {
    pub(super) async fn start(cfg: &DaemonConfig) -> Result<Self> {
        let app = build_router(Arc::new(DaemonState::from_config(cfg)?));
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let task = tokio::spawn(async move { axum::serve(listener, app).await });
        Ok(Self {
            addr,
            running: Running::Task(task),
        })
    }

    pub(super) fn launch(cmd: &mut Command) -> Result<(Self, String)> {
        let mut child = cmd
            .args(["--bind", "127.0.0.1:0"])
            .stderr(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()?;
        let stderr = child.stderr.take().ok_or("missing stderr")?;
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        let logs = std::thread::spawn(move || {
            let mut reader = BufReader::new(stderr);
            let mut line = String::new();
            if reader.read_line(&mut line).is_ok() {
                let _ = tx.send(line);
            }
            let mut tail = String::new();
            reader.take(64 * 1024).read_to_string(&mut tail)?;
            Ok(tail)
        });
        let running = Running::Process(child, Some(logs));
        let line = rx.recv_timeout(Duration::from_secs(8))?;
        let addr = line
            .split_whitespace()
            .find_map(|field| field.strip_prefix("bind="))
            .ok_or("daemon did not bind")?
            .parse()?;
        Ok((Self { addr, running }, line))
    }

    pub(super) fn finish_logs(mut self) -> Result<String> {
        let Running::Process(child, logs) = &mut self.running else {
            return Err("server has no process log".into());
        };
        child.kill()?;
        child.wait()?;
        let handle = logs.take().ok_or("missing log reader")?;
        Ok(handle.join().map_err(|_| "log reader failed")??)
    }

    pub(super) async fn send(
        &self,
        method: &str,
        path: &str,
        headers: &str,
        body: &[u8],
    ) -> Result<Response> {
        let mut bytes = Vec::new();
        timeout(Duration::from_secs(8), async {
            let mut socket = TcpStream::connect(self.addr).await?;
            let mut request = format!(
                "{method} {path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\
                 Content-Type: application/json\r\nAccept: application/json, text/event-stream\r\n\
                 {headers}Content-Length: {}\r\n\r\n",
                self.addr,
                body.len()
            )
            .into_bytes();
            request.extend_from_slice(body);
            socket.write_all(&request).await?;
            socket.take(2 * 1024 * 1024).read_to_end(&mut bytes).await
        })
        .await??;
        let split = bytes
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or("missing HTTP response")?;
        let headers = std::str::from_utf8(&bytes[..split])?.to_owned();
        let status = headers
            .split_whitespace()
            .nth(1)
            .ok_or("missing status")?
            .parse()?;
        let mut body = bytes.split_off(split + 4);
        if headers
            .to_lowercase()
            .contains("transfer-encoding: chunked")
        {
            body = decode_chunks(&body)?;
        }
        Ok(Response {
            status,
            headers,
            body,
        })
    }

    pub(super) async fn request(&self, method: &str, path: &str, body: &[u8]) -> Result<Response> {
        self.send(
            method,
            path,
            &format!("Authorization: Bearer {TOKEN}\r\n"),
            body,
        )
        .await
    }
}

fn decode_chunks(mut bytes: &[u8]) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    loop {
        let line = bytes
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or("truncated chunk")?;
        let size = usize::from_str_radix(std::str::from_utf8(&bytes[..line])?, 16)?;
        if size == 0 {
            return Ok(body);
        }
        bytes = &bytes[line + 2..];
        body.extend_from_slice(bytes.get(..size).ok_or("truncated data")?);
        bytes = bytes.get(size + 2..).ok_or("missing chunk end")?;
    }
}

impl Response {
    fn mcp(&self) -> Result<Value> {
        assert_eq!(self.status, 200, "{}", String::from_utf8_lossy(&self.body));
        let body = std::str::from_utf8(&self.body)?;
        let payload = body
            .lines()
            .filter_map(|line| line.strip_prefix("data:"))
            .map(str::trim)
            .find(|line| line.starts_with('{'))
            .unwrap_or(body);
        Ok(serde_json::from_str(payload)?)
    }
}

pub(super) async fn rpc(
    server: &Server,
    headers: &str,
    id: u32,
    method: &str,
    params: Value,
) -> Result<Value> {
    let body =
        serde_json::to_vec(&json!({"jsonrpc":"2.0","id":id,"method":method,"params":params}))?;
    let result = server.send("POST", "/mcp", headers, &body).await?.mcp()?;
    assert_eq!(result["id"], id);
    Ok(result)
}

pub(super) fn initialize_request() -> Result<Vec<u8>> {
    let init = serde_json::to_vec(&json!({
        "jsonrpc":"2.0","id":1,"method":"initialize",
        "params":{"protocolVersion":"2025-11-25","capabilities":{},
                  "clientInfo":{"name":"daemon-suite","version":"1"}}
    }))?;
    Ok(init)
}

pub(super) async fn mcp_session(server: &Server) -> Result<String> {
    let init = initialize_request()?;
    assert_eq!(server.send("POST", "/mcp", "", &init).await?.status, 401);
    let response = server.request("POST", "/mcp", &init).await?;
    assert_eq!(response.mcp()?["result"]["protocolVersion"], "2025-11-25");
    let session = response
        .headers
        .lines()
        .filter_map(|l| l.split_once(':'))
        .find(|(name, _)| name.eq_ignore_ascii_case("mcp-session-id"))
        .ok_or("missing MCP session")?
        .1
        .trim();
    let headers = format!(
        "Authorization: Bearer {TOKEN}\r\nMcp-Session-Id: {session}\r\nMCP-Protocol-Version: 2025-11-25\r\n"
    );
    let ready = br#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
    assert_eq!(
        server.send("POST", "/mcp", &headers, ready).await?.status,
        202
    );
    Ok(headers)
}
