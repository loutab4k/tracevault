use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use bytes::Bytes;
use regex::Regex;
use rusqlite::OptionalExtension;
use serde_json::{Map, Value};
use tv_spec::{Actor, EventType, SafeFilename};
use url::Url;

use crate::hash::{epoch_secs_to_iso, sha256_digest, truncate_chars};
use crate::sqlite_snapshot::{DEFAULT_BACKUP_MAX_BYTES, with_readonly_sqlite_snapshot};
use crate::{
    AdapterError, DiscoveredSession, RawAdapterEvent, RawArtifactPayload, SourceAdapter,
    SourceSession,
};

const MAX_DECOMPRESSED_BYTES: u64 = 128 * 1024 * 1024;
const MAX_RAW_ROLLOUT_BYTES: u64 = 128 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct CodexAdapter {
    codex_dir: PathBuf,
    backup_max_bytes: u64,
}

impl CodexAdapter {
    #[must_use]
    pub fn new(codex_dir: PathBuf) -> Self {
        Self {
            codex_dir,
            backup_max_bytes: DEFAULT_BACKUP_MAX_BYTES,
        }
    }

    #[must_use]
    pub fn codex_dir(&self) -> &Path {
        &self.codex_dir
    }

    pub fn list_summaries(&self) -> Result<Vec<CodexThreadSummary>, AdapterError> {
        let state_db = self.codex_dir.join("state_5.sqlite");
        with_readonly_sqlite_snapshot(&state_db, self.backup_max_bytes, |conn| {
            let map_err = |e: rusqlite::Error| AdapterError::SourceIo(e.to_string());
            let mut stmt = conn
                .prepare(
                    "SELECT id, rollout_path, cwd, title, git_origin_url, \
                     created_at, updated_at, first_user_message \
                     FROM threads ORDER BY id ASC",
                )
                .map_err(map_err)?;
            let rows = stmt
                .query_map([], |r| {
                    Ok(CodexThreadSummary {
                        id: r.get(0)?,
                        rollout_path: r.get(1)?,
                        cwd: r.get::<_, Option<String>>(2)?.unwrap_or_default(),
                        title: r.get::<_, Option<String>>(3)?.unwrap_or_default(),
                        git_origin_url: r.get(4)?,
                        created_at: r.get::<_, Option<i64>>(5)?.unwrap_or(0),
                        updated_at: r.get::<_, Option<i64>>(6)?.unwrap_or(0),
                        first_user_message: r.get::<_, Option<String>>(7)?.unwrap_or_default(),
                    })
                })
                .map_err(map_err)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(map_err)?;
            Ok(rows)
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodexThreadSummary {
    pub id: String,
    pub rollout_path: String,
    pub cwd: String,
    pub title: String,
    pub git_origin_url: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
    pub first_user_message: String,
}

struct CodexThreadRow {
    id: String,
    rollout_path: String,
    cwd: String,
    title: String,
    git_branch: Option<String>,
    git_sha: Option<String>,
    git_origin_url: Option<String>,
    model: Option<String>,
    created_at: Option<i64>,
    updated_at: Option<i64>,
    first_user_message: Option<String>,
}

struct CodexPatterns {
    url_userinfo: Regex,
    scp_auth: Regex,
    scp_plain: Regex,
    exit_code: Regex,
}

fn patterns() -> Option<&'static CodexPatterns> {
    static PATS: OnceLock<Option<CodexPatterns>> = OnceLock::new();
    PATS.get_or_init(|| {
        Some(CodexPatterns {
            url_userinfo: Regex::new(r"(?i)^([a-z][a-z0-9+.-]*://)[^/\s]*@").ok()?,
            scp_auth: Regex::new(r"^[^\s]+@([A-Za-z0-9.-]+):/?([^/\s@?#][^@\s?#]*?)(?:\.git)?/?$")
                .ok()?,
            scp_plain: Regex::new(r"^([A-Za-z0-9.-]+):/?([^/\s@?#][^@\s?#]*?)(?:\.git)?/?$")
                .ok()?,
            exit_code: Regex::new(r"(?m)^(?:Process exited with code|Exit code):\s*(-?\d+)\b")
                .ok()?,
        })
    })
    .as_ref()
}

fn parse_url_repo_id(raw: &str, url_userinfo: &Regex) -> Option<String> {
    if raw.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    let stripped = url_userinfo.replace(raw, "$1");
    if stripped.contains('@') {
        return None;
    }
    let parsed = Url::parse(&stripped).ok()?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return None;
    }
    let host = parsed.host_str()?;
    let trimmed = parsed.path().trim_matches('/');
    let clean_path = trimmed.strip_suffix(".git").unwrap_or(trimmed);
    if clean_path.is_empty() {
        Some(host.to_owned())
    } else {
        Some(format!("{host}/{clean_path}"))
    }
}

#[must_use]
pub fn normalize_repo_id(origin_url: Option<&str>) -> Option<String> {
    let raw = origin_url?.trim();
    if raw.is_empty() || raw.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    let pats = patterns()?;
    if raw.contains("://") {
        return parse_url_repo_id(raw, &pats.url_userinfo);
    }
    if raw.contains('@') {
        let caps = pats.scp_auth.captures(raw)?;
        let host = caps.get(1)?.as_str();
        let repo_path = caps.get(2)?.as_str().trim_matches('/');
        return (!repo_path.is_empty()).then(|| format!("{host}/{repo_path}"));
    }
    if let Some(caps) = pats.scp_plain.captures(raw) {
        let host = caps.get(1)?.as_str();
        let repo_path = caps.get(2)?.as_str().trim_matches('/');
        if !repo_path.is_empty() {
            return Some(format!("{host}/{repo_path}"));
        }
    }
    None
}

fn resolve_rollout_path(rollout_path: &str, codex_dir: &Path) -> Result<PathBuf, AdapterError> {
    let canonical_codex = fs::canonicalize(codex_dir)
        .map_err(|e| AdapterError::SourceIo(format!("canonicalize codex_dir failed: {e}")))?;
    let orig = PathBuf::from(rollout_path);
    let name = orig
        .file_name()
        .ok_or_else(|| AdapterError::MalformedRecord("empty rollout filename".to_owned()))?
        .to_os_string();
    let mut orig_zst = orig.as_os_str().to_os_string();
    orig_zst.push(".zst");
    let mut name_zst = name.clone();
    name_zst.push(".zst");
    let archived = canonical_codex.join("archived_sessions");

    let candidates = [
        orig,
        PathBuf::from(orig_zst),
        archived.join(&name),
        archived.join(name_zst),
    ];
    for cand in candidates {
        if cand.exists() {
            let resolved = fs::canonicalize(&cand)
                .map_err(|e| AdapterError::SourceIo(format!("canonicalize rollout failed: {e}")))?;
            if resolved.starts_with(&canonical_codex) {
                return Ok(resolved);
            }
        }
    }
    Err(AdapterError::NotFound(format!(
        "Codex rollout file not found inside codex_dir for {rollout_path}"
    )))
}

fn read_bounded_file(path: &Path, max_bytes: u64) -> Result<Vec<u8>, AdapterError> {
    let file = File::open(path)
        .map_err(|e| AdapterError::SourceIo(format!("open rollout failed: {e}")))?;
    let meta = file
        .metadata()
        .map_err(|e| AdapterError::SourceIo(format!("stat rollout failed: {e}")))?;
    if meta.len() > max_bytes {
        return Err(AdapterError::MalformedRecord(format!(
            "rollout file exceeded {max_bytes} byte cap"
        )));
    }
    let mut buf = Vec::new();
    Read::take(file, max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| AdapterError::SourceIo(format!("read rollout failed: {e}")))?;
    if (buf.len() as u64) > max_bytes {
        return Err(AdapterError::MalformedRecord(format!(
            "rollout file exceeded {max_bytes} byte cap"
        )));
    }
    Ok(buf)
}

fn decompress_bounded_zst(raw_bytes: &[u8]) -> Result<Vec<u8>, AdapterError> {
    let decoder = zstd::stream::read::Decoder::new(Cursor::new(raw_bytes))
        .map_err(|e| AdapterError::MalformedRecord(format!("zstd init failed: {e}")))?;
    let mut out = Vec::new();
    let mut limited = decoder.take(MAX_DECOMPRESSED_BYTES + 1);
    limited
        .read_to_end(&mut out)
        .map_err(|e| AdapterError::MalformedRecord(format!("zstd decode failed: {e}")))?;
    if (out.len() as u64) > MAX_DECOMPRESSED_BYTES {
        return Err(AdapterError::MalformedRecord(
            "zstd rollout exceeded 128 MiB decompression cap".to_owned(),
        ));
    }
    Ok(out)
}

fn decode_rollout_lines(
    raw_bytes: &[u8],
    rollout_path: &Path,
) -> Result<Vec<Map<String, Value>>, AdapterError> {
    let is_zst = rollout_path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("zst"));
    let owned;
    let payload: &[u8] = if is_zst {
        owned = decompress_bounded_zst(raw_bytes)?;
        &owned
    } else {
        raw_bytes
    };
    let text = String::from_utf8_lossy(payload);
    let lines: Vec<&str> = text.lines().filter(|ln| !ln.trim().is_empty()).collect();
    let mut records = Vec::with_capacity(lines.len());
    for (idx, line) in lines.iter().enumerate() {
        match serde_json::from_str::<Value>(line) {
            Ok(Value::Object(map)) => records.push(map),
            Ok(_) => {}
            Err(err) if idx + 1 == lines.len() => {
                let _ = err;
            }
            Err(err) => {
                return Err(AdapterError::MalformedRecord(format!(
                    "invalid rollout jsonl at line {}: {err}",
                    idx + 1
                )));
            }
        }
    }
    Ok(records)
}

fn extract_message_text(content: Option<&Value>) -> String {
    match content {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Array(items)) => {
            let mut parts = Vec::new();
            for item in items {
                match item {
                    Value::String(s) => parts.push(s.as_str()),
                    Value::Object(obj) => {
                        let txt = obj
                            .get("text")
                            .or_else(|| obj.get("input_text"))
                            .or_else(|| obj.get("output_text"))
                            .and_then(Value::as_str);
                        if let Some(t) = txt {
                            parts.push(t);
                        }
                    }
                    _ => {}
                }
            }
            parts.join("\n")
        }
        _ => String::new(),
    }
}

fn stringify_field(val: Option<&Value>) -> String {
    match val {
        None => String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(other) => serde_json::to_string(other).unwrap_or_default(),
    }
}

fn extract_meta_exit_code(val: &Value) -> Option<i32> {
    val.as_object()?
        .get("metadata")?
        .as_object()?
        .get("exit_code")?
        .as_i64()
        .and_then(|v| i32::try_from(v).ok())
}

fn parse_exit_code(raw_output: Option<&Value>, content: &str) -> Option<i32> {
    if let Some(v) = raw_output.and_then(extract_meta_exit_code) {
        return Some(v);
    }
    if content.starts_with('{')
        && let Ok(parsed) = serde_json::from_str::<Value>(content)
        && let Some(v) = extract_meta_exit_code(&parsed)
    {
        return Some(v);
    }
    let header: String = content.lines().take(6).collect::<Vec<_>>().join("\n");
    patterns()?
        .exit_code
        .captures(&header)
        .and_then(|c| c.get(1))
        .and_then(|m| m.as_str().parse::<i32>().ok())
}

fn parse_tool_output_item(
    payload: &Map<String, Value>,
    seq: usize,
    ts: String,
    call_spans: &BTreeMap<String, String>,
) -> RawAdapterEvent {
    let call_id = payload.get("call_id").and_then(Value::as_str).unwrap_or("");
    let out_val = payload.get("output");
    let content = stringify_field(out_val);
    let exit_code = parse_exit_code(out_val, &content);
    let event_type = if exit_code.is_some_and(|c| c != 0) {
        EventType::Error
    } else {
        EventType::ToolResult
    };
    let out_suffix = if call_id.is_empty() {
        seq.to_string()
    } else {
        call_id.to_owned()
    };
    RawAdapterEvent {
        span_id: format!("codex:out:{out_suffix}"),
        parent_span_id: call_spans.get(call_id).cloned(),
        ts,
        source: "codex".to_owned(),
        actor: Actor::Tool,
        event_type,
        tool_name: None,
        exit_code,
        tokens: None,
        duration_ms: None,
        raw_content: content,
        reasoning: None,
    }
}

fn parse_response_item(
    rec: &Map<String, Value>,
    payload: &Map<String, Value>,
    seq: usize,
    call_spans: &mut BTreeMap<String, String>,
) -> Option<RawAdapterEvent> {
    let ptype = payload.get("type").and_then(Value::as_str).unwrap_or("");
    let ts = rec
        .get("timestamp")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let item_id = payload
        .get("id")
        .or_else(|| payload.get("call_id"))
        .and_then(Value::as_str)
        .map_or_else(
            || {
                let ord = rec
                    .get("ordinal")
                    .and_then(Value::as_u64)
                    .map_or_else(|| seq.to_string(), |v| v.to_string());
                format!("ord_{ord}")
            },
            str::to_owned,
        );
    let span_id = format!("codex:{item_id}");

    match ptype {
        "message" => {
            let role = payload
                .get("role")
                .and_then(Value::as_str)
                .unwrap_or("assistant");
            let actor = match role {
                "user" => Actor::User,
                "assistant" => Actor::Assistant,
                "system" | "developer" => Actor::System,
                _ => return None,
            };
            let text = extract_message_text(payload.get("content"));
            if text.is_empty() {
                return None;
            }
            Some(RawAdapterEvent {
                span_id,
                parent_span_id: None,
                ts,
                source: "codex".to_owned(),
                actor,
                event_type: EventType::Message,
                tool_name: None,
                exit_code: None,
                tokens: None,
                duration_ms: None,
                raw_content: text,
                reasoning: None,
            })
        }
        "custom_tool_call" | "function_call" => {
            let call_id = payload
                .get("call_id")
                .and_then(Value::as_str)
                .unwrap_or(&item_id)
                .to_owned();
            call_spans.insert(call_id, span_id.clone());
            let raw_in = if ptype == "custom_tool_call" {
                payload.get("input")
            } else {
                payload.get("arguments")
            };
            let tool_name = payload
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or(ptype)
                .to_owned();
            Some(RawAdapterEvent {
                span_id,
                parent_span_id: None,
                ts,
                source: "codex".to_owned(),
                actor: Actor::Assistant,
                event_type: EventType::ToolCall,
                tool_name: Some(tool_name),
                exit_code: None,
                tokens: None,
                duration_ms: None,
                raw_content: stringify_field(raw_in),
                reasoning: None,
            })
        }
        "custom_tool_call_output" | "function_call_output" => {
            Some(parse_tool_output_item(payload, seq, ts, call_spans))
        }
        _ => None,
    }
}

fn parse_codex_events(records: &[Map<String, Value>]) -> Vec<RawAdapterEvent> {
    let mut events = Vec::new();
    let mut call_spans = BTreeMap::new();
    for rec in records {
        let Some(payload) = rec.get("payload").and_then(Value::as_object) else {
            continue;
        };
        let next_seq = events.len() + 1;
        let rec_type = rec.get("type").and_then(Value::as_str).unwrap_or("");
        let ev = if rec_type == "response_item" {
            parse_response_item(rec, payload, next_seq, &mut call_spans)
        } else if rec_type == "event_msg"
            && payload.get("type").and_then(Value::as_str) == Some("task_complete")
        {
            let turn_id = payload
                .get("turn_id")
                .and_then(Value::as_str)
                .map_or_else(|| next_seq.to_string(), str::to_owned);
            let duration_ms = payload.get("duration_ms").and_then(Value::as_u64);
            Some(RawAdapterEvent {
                span_id: format!("codex:turn_complete:{turn_id}"),
                parent_span_id: None,
                ts: rec
                    .get("timestamp")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned(),
                source: "codex".to_owned(),
                actor: Actor::System,
                event_type: EventType::Message,
                tool_name: None,
                exit_code: None,
                tokens: None,
                duration_ms,
                raw_content: "task_complete".to_owned(),
                reasoning: None,
            })
        } else {
            None
        };
        if let Some(event) = ev {
            events.push(event);
        }
    }
    events
}

impl SourceAdapter for CodexAdapter {
    fn source_name(&self) -> &'static str {
        "codex"
    }

    fn discover(&self) -> Result<Vec<DiscoveredSession>, AdapterError> {
        let summaries = self.list_summaries()?;
        Ok(summaries
            .into_iter()
            .map(|s| DiscoveredSession {
                source: "codex".to_owned(),
                native_id: s.id,
                title: s.title,
                cwd: (!s.cwd.is_empty()).then(|| PathBuf::from(s.cwd)),
                updated_at: epoch_secs_to_iso(Some(s.updated_at)),
            })
            .collect())
    }

    fn load_session(&self, native_id: &str) -> Result<SourceSession, AdapterError> {
        let state_db = self.codex_dir.join("state_5.sqlite");
        let row = with_readonly_sqlite_snapshot(&state_db, self.backup_max_bytes, |conn| {
            let map_err = |e: rusqlite::Error| AdapterError::SourceIo(e.to_string());
            conn.query_row(
                "SELECT id, rollout_path, cwd, title, git_branch, git_sha, git_origin_url, \
                 model, created_at, updated_at, first_user_message \
                 FROM threads WHERE id = ?1",
                [native_id],
                |r| {
                    Ok(CodexThreadRow {
                        id: r.get(0)?,
                        rollout_path: r.get(1)?,
                        cwd: r.get::<_, Option<String>>(2)?.unwrap_or_default(),
                        title: r.get::<_, Option<String>>(3)?.unwrap_or_default(),
                        git_branch: r.get(4)?,
                        git_sha: r.get(5)?,
                        git_origin_url: r.get(6)?,
                        model: r.get(7)?,
                        created_at: r.get(8)?,
                        updated_at: r.get(9)?,
                        first_user_message: r.get(10)?,
                    })
                },
            )
            .optional()
            .map_err(map_err)?
            .ok_or_else(|| {
                AdapterError::NotFound(format!(
                    "Codex thread not found in state_5.sqlite: {native_id}"
                ))
            })
        })?;

        let rp = resolve_rollout_path(&row.rollout_path, &self.codex_dir)?;
        let raw_vec = read_bounded_file(&rp, MAX_RAW_ROLLOUT_BYTES)?;
        let raw_bytes = Bytes::from(raw_vec);
        let records = decode_rollout_lines(&raw_bytes, &rp)?;
        let events = parse_codex_events(&records);

        let models = row
            .model
            .filter(|m| !m.is_empty())
            .into_iter()
            .collect::<Vec<_>>();
        let first_user_text = row
            .first_user_message
            .filter(|s| !s.is_empty())
            .or_else(|| {
                events
                    .iter()
                    .find(|e| e.actor == Actor::User && !e.raw_content.is_empty())
                    .map(|e| e.raw_content.clone())
            })
            .unwrap_or_default();

        let base_name = rp
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| AdapterError::MalformedRecord("non-utf8 rollout filename".to_owned()))?;
        let raw_filename = SafeFilename::parse(format!("codex_{base_name}"))?;
        let raw_sha256 = sha256_digest(&raw_bytes)?;

        Ok(SourceSession {
            source: "codex".to_owned(),
            native_id: row.id.clone(),
            title: truncate_chars(&row.title, 200),
            cwd: (!row.cwd.is_empty()).then(|| PathBuf::from(row.cwd)),
            repo_id: normalize_repo_id(row.git_origin_url.as_deref()),
            branch: row.git_branch.filter(|b| !b.is_empty()),
            base_commit: row.git_sha.filter(|s| !s.is_empty()),
            final_commit: None,
            created_at: epoch_secs_to_iso(row.created_at),
            updated_at: epoch_secs_to_iso(row.updated_at),
            models,
            linked_native_ids: vec![("codex".to_owned(), row.id.clone())],
            first_user_text,
            outcome: "success".to_owned(),
            raw_artifact: RawArtifactPayload {
                artifact_id: format!("codex:{}", row.id),
                source: "codex".to_owned(),
                storage_kind: "file".to_owned(),
                source_path: rp,
                raw_filename,
                raw_bytes,
                raw_sha256,
            },
            events,
        })
    }
}
