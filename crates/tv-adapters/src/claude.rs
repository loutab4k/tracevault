use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use bytes::Bytes;
use serde_json::{Map, Value};
use tv_spec::{Actor, EventType, SafeFilename};

use crate::hash::{safe_id_part, sha256_digest, truncate_chars};
use crate::{
    AdapterError, DiscoveredSession, RawAdapterEvent, RawArtifactPayload, SourceAdapter,
    SourceSession, numeric_exit_code, outcome_from_events,
};

const MAX_CLAUDE_FILE_BYTES: u64 = crate::DEFAULT_MAX_DECOMPRESSED_BYTES;
const HEAD_BYTES: u64 = 512 * 1024;
const HEAD_LINES: usize = 64;
const TAIL_BYTES: u64 = 64 * 1024;

#[derive(Debug, Clone)]
pub struct ClaudeAdapter {
    projects_dir: PathBuf,
}

impl ClaudeAdapter {
    #[must_use]
    pub fn new(projects_dir: PathBuf) -> Self {
        Self { projects_dir }
    }

    fn collect_jsonl_files(&self) -> Result<Vec<PathBuf>, AdapterError> {
        let mut files = Vec::new();
        if !self.projects_dir.exists() {
            return Ok(files);
        }
        visit_jsonl(&self.projects_dir, &mut files)?;
        files.sort();
        Ok(files)
    }

    fn find_session_file(&self, native_id: &str) -> Result<PathBuf, AdapterError> {
        let target_name = format!("{native_id}.jsonl");
        for path in self.collect_jsonl_files()? {
            if path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n == target_name)
            {
                return Ok(path);
            }
        }
        Err(AdapterError::NotFound(format!(
            "Claude Code session not found: {native_id}"
        )))
    }
}

fn visit_jsonl(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), AdapterError> {
    let entries = fs::read_dir(dir)
        .map_err(|e| AdapterError::SourceIo(format!("read claude dir failed: {e}")))?;
    for entry in entries {
        let entry =
            entry.map_err(|e| AdapterError::SourceIo(format!("read dir entry failed: {e}")))?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| AdapterError::SourceIo(format!("stat entry failed: {e}")))?;
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            visit_jsonl(&path, out)?;
        } else if meta.is_file() && path.extension().and_then(|e| e.to_str()) == Some("jsonl") {
            out.push(path);
        }
    }
    Ok(())
}

fn base_claude_event(
    span_id: String,
    ts: &str,
    actor: Actor,
    event_type: EventType,
    raw_content: String,
) -> RawAdapterEvent {
    RawAdapterEvent {
        span_id,
        parent_span_id: None,
        ts: ts.to_owned(),
        source: "claude".to_owned(),
        actor,
        event_type,
        tool_name: None,
        exit_code: None,
        tokens: None,
        duration_ms: None,
        raw_content,
        reasoning: None,
    }
}

fn push_claude_block(
    obj: &Map<String, Value>,
    ts: &str,
    uuid: &str,
    idx: usize,
    actor: Actor,
    out: &mut Vec<RawAdapterEvent>,
) {
    match obj.get("type").and_then(Value::as_str).unwrap_or("") {
        "text" => {
            if let Some(txt) = obj.get("text").and_then(Value::as_str)
                && !txt.is_empty()
            {
                out.push(base_claude_event(
                    format!("claude:{uuid}:{idx}"),
                    ts,
                    actor,
                    EventType::Message,
                    txt.to_owned(),
                ));
            }
        }
        "thinking" => {
            if let Some(thinking) = obj.get("thinking").and_then(Value::as_str)
                && !thinking.is_empty()
            {
                let mut ev = base_claude_event(
                    format!("claude:{uuid}:thinking:{idx}"),
                    ts,
                    Actor::Assistant,
                    EventType::Message,
                    String::new(),
                );
                ev.reasoning = Some(thinking.to_owned());
                out.push(ev);
            }
        }
        "tool_use" => {
            let id = obj.get("id").and_then(Value::as_str).unwrap_or(uuid);
            let name = obj
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("tool")
                .to_owned();
            let input = obj
                .get("input")
                .and_then(|v| serde_json::to_string(v).ok())
                .unwrap_or_default();
            let mut ev = base_claude_event(
                format!("claude:tool:{id}"),
                ts,
                Actor::Assistant,
                EventType::ToolCall,
                input,
            );
            ev.tool_name = Some(name);
            out.push(ev);
        }
        "tool_result" => {
            let tool_use_id = obj
                .get("tool_use_id")
                .and_then(Value::as_str)
                .unwrap_or(uuid);
            let is_error = obj.get("is_error").and_then(Value::as_bool);
            let exit_code = obj
                .get("exit_code")
                .and_then(numeric_exit_code)
                .or_else(|| is_error.map(i32::from));
            let content = match obj.get("content") {
                Some(Value::String(s)) => s.clone(),
                Some(other) => serde_json::to_string(other).unwrap_or_default(),
                None => String::new(),
            };
            let ev_type = if is_error == Some(true) || exit_code.is_some_and(|code| code != 0) {
                EventType::Error
            } else {
                EventType::ToolResult
            };
            let mut ev = base_claude_event(
                format!("claude:res:{tool_use_id}:{idx}"),
                ts,
                Actor::Tool,
                ev_type,
                content,
            );
            ev.parent_span_id = Some(format!("claude:tool:{tool_use_id}"));
            ev.exit_code = exit_code;
            out.push(ev);
        }
        _ => {}
    }
}

fn extract_claude_content(
    msg: &Map<String, Value>,
    ts: &str,
    uuid: &str,
    actor: Actor,
    out: &mut Vec<RawAdapterEvent>,
) {
    match msg.get("content") {
        Some(Value::String(s)) if !s.is_empty() => out.push(base_claude_event(
            format!("claude:{uuid}"),
            ts,
            actor,
            EventType::Message,
            s.clone(),
        )),
        Some(Value::Array(blocks)) => {
            for (idx, block) in blocks.iter().enumerate() {
                if let Some(obj) = block.as_object() {
                    push_claude_block(obj, ts, uuid, idx, actor, out);
                }
            }
        }
        _ => {}
    }
}

fn user_title(record: &Value) -> Option<String> {
    let message = record.get("message")?;
    if message
        .get("role")
        .or_else(|| record.get("type"))?
        .as_str()?
        != "user"
    {
        return None;
    }
    let text = match message.get("content")? {
        Value::String(s) => s.as_str(),
        Value::Array(blocks) => blocks.iter().find_map(|block| {
            if block.get("type")?.as_str()? == "text" {
                block.get("text")?.as_str().filter(|s| !s.trim().is_empty())
            } else {
                None
            }
        })?,
        _ => return None,
    };
    (!text.trim().is_empty()).then(|| truncate_chars(text.trim(), 120))
}

fn discover_file(path: &Path, stem: &str) -> io::Result<DiscoveredSession> {
    let mut file = File::open(path)?;
    let mut cwd = None;
    let mut title = None;
    let head = BufReader::new((&mut file).take(HEAD_BYTES));
    for line in head.split(b'\n').take(HEAD_LINES) {
        let Ok(record) = serde_json::from_slice::<Value>(&line?) else {
            continue;
        };
        if cwd.is_none() {
            cwd = record
                .get("cwd")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(PathBuf::from);
        }
        if title.is_none() {
            title = user_title(&record);
        }
        if cwd.is_some() && title.is_some() {
            break;
        }
    }

    let start = file.metadata()?.len().saturating_sub(TAIL_BYTES + 1);
    file.seek(SeekFrom::Start(start))?;
    let mut tail = Vec::new();
    file.take(TAIL_BYTES + 1).read_to_end(&mut tail)?;
    let complete = if start == 0 {
        tail.as_slice()
    } else {
        tail.splitn(2, |byte| *byte == b'\n')
            .nth(1)
            .unwrap_or_default()
    };
    let updated_at = complete
        .rsplit(|byte| *byte == b'\n')
        .filter_map(|line| serde_json::from_slice::<Value>(line).ok())
        .find_map(|r| {
            r.get("timestamp")?
                .as_str()
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
        })
        .unwrap_or_default();
    Ok(DiscoveredSession {
        source: "claude".to_owned(),
        native_id: stem.to_owned(),
        title: title.unwrap_or_else(|| stem.to_owned()),
        cwd,
        repo_id: None,
        updated_at,
    })
}

fn load_transcript(path: &Path) -> Result<Bytes, AdapterError> {
    let source_error = |e| AdapterError::SourceIo(format!("read claude session failed: {e}"));
    let too_large = || AdapterError::MalformedRecord("Claude session exceeds 128 MiB".to_owned());
    let file = File::open(path).map_err(source_error)?;
    let len = file.metadata().map_err(source_error)?.len();
    if len > MAX_CLAUDE_FILE_BYTES {
        return Err(too_large());
    }
    let mut raw = Vec::with_capacity(usize::try_from(len).unwrap_or_default());
    file.take(MAX_CLAUDE_FILE_BYTES + 1)
        .read_to_end(&mut raw)
        .map_err(source_error)?;
    if raw.len() as u64 > MAX_CLAUDE_FILE_BYTES {
        return Err(too_large());
    }
    Ok(Bytes::from(raw))
}

fn push_record(
    rec: &Map<String, Value>,
    index: usize,
    ts: &str,
    events: &mut Vec<RawAdapterEvent>,
    models: &mut Vec<String>,
) {
    let uuid = rec
        .get("uuid")
        .and_then(Value::as_str)
        .map_or_else(|| format!("line-{index}"), str::to_owned);
    if rec.get("type").and_then(Value::as_str) == Some("error")
        || rec.get("isApiErrorMessage").and_then(Value::as_bool) == Some(true)
    {
        let content = rec
            .get("message")
            .map(|m| m.get("content").unwrap_or(m))
            .map(|value| {
                value
                    .as_str()
                    .map_or_else(|| value.to_string(), str::to_owned)
            })
            .unwrap_or_default();
        events.push(base_claude_event(
            format!("claude:{uuid}"),
            ts,
            Actor::System,
            EventType::Error,
            content,
        ));
        return;
    }
    let Some(msg) = rec.get("message").and_then(Value::as_object) else {
        return;
    };
    if let Some(model) = msg
        .get("model")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        && !models.iter().any(|m| m == model)
    {
        models.push(model.to_owned());
    }
    let role = msg
        .get("role")
        .and_then(Value::as_str)
        .or_else(|| rec.get("type").and_then(Value::as_str))
        .unwrap_or("system");
    let actor = match role {
        "user" => Actor::User,
        "assistant" => Actor::Assistant,
        _ => Actor::System,
    };
    extract_claude_content(msg, ts, &uuid, actor, events);
}

impl SourceAdapter for ClaudeAdapter {
    fn source_name(&self) -> &'static str {
        "claude"
    }

    fn discover(&self) -> Result<Vec<DiscoveredSession>, AdapterError> {
        let mut sessions = Vec::new();
        for path in self.collect_jsonl_files()? {
            let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            sessions.push(discover_file(&path, stem).map_err(|e| {
                AdapterError::SourceIo(format!("discover Claude session failed: {e}"))
            })?);
        }
        Ok(sessions)
    }

    fn load_session(&self, native_id: &str) -> Result<SourceSession, AdapterError> {
        let path = self.find_session_file(native_id)?;
        let raw_bytes = load_transcript(&path)?;
        let records = raw_bytes
            .split(|byte| *byte == b'\n')
            .filter_map(|line| serde_json::from_slice::<Map<String, Value>>(line).ok());

        let mut events = Vec::new();
        let mut models = Vec::new();
        let mut cwd = None;
        let mut branch = None;
        let mut parent_session_id = None;
        let mut created_at = String::new();
        let mut updated_at = String::new();

        for (idx, rec) in records.enumerate() {
            if cwd.is_none()
                && let Some(c) = rec
                    .get("cwd")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
            {
                cwd = Some(PathBuf::from(c));
            }
            if branch.is_none()
                && let Some(b) = rec
                    .get("gitBranch")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
            {
                branch = Some(b.to_owned());
            }
            if parent_session_id.is_none()
                && let Some(id) = rec
                    .get("parentSessionId")
                    .or_else(|| rec.get("parent_session_id"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            {
                parent_session_id = Some(format!("claude:{id}"));
            }
            let ts = rec.get("timestamp").and_then(Value::as_str).unwrap_or("");
            if !ts.is_empty() {
                if created_at.is_empty() {
                    ts.clone_into(&mut created_at);
                }
                ts.clone_into(&mut updated_at);
            }
            push_record(&rec, idx, ts, &mut events, &mut models);
        }

        let repo_id = cwd.as_deref().and_then(crate::infer_repo_id_from_cwd);

        let first_user_text = events
            .iter()
            .find(|e| e.actor == Actor::User && !e.raw_content.is_empty())
            .map_or_else(String::new, |e| e.raw_content.clone());
        let title = if first_user_text.is_empty() {
            native_id.to_owned()
        } else {
            truncate_chars(first_user_text.trim(), 160)
        };
        let raw_filename =
            SafeFilename::parse(format!("claude_{}.jsonl", safe_id_part(native_id)))?;
        let raw_sha256 = sha256_digest(&raw_bytes)?;

        Ok(SourceSession {
            source: "claude".to_owned(),
            native_id: native_id.to_owned(),
            title,
            cwd,
            repo_id,
            branch,
            base_commit: None,
            final_commit: None,
            created_at,
            updated_at,
            models,
            linked_native_ids: Vec::new(),
            parent_session_id,
            first_user_text,
            outcome: outcome_from_events(&events),
            raw_artifact: RawArtifactPayload {
                artifact_id: format!("claude:{native_id}"),
                source: "claude".to_owned(),
                storage_kind: "file".to_owned(),
                source_path: path,
                raw_filename,
                raw_bytes,
                raw_sha256,
            },
            events,
        })
    }
}
