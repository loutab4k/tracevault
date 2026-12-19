use std::fs;
use std::path::{Path, PathBuf};

use bytes::Bytes;
use serde_json::{Map, Value};
use tv_spec::{Actor, EventType, SafeFilename};

use crate::hash::{safe_id_part, sha256_digest, truncate_chars};
use crate::{
    AdapterError, DiscoveredSession, RawAdapterEvent, RawArtifactPayload, SourceAdapter,
    SourceSession,
};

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
        } else if path.extension().and_then(|e| e.to_str()) == Some("jsonl") {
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
            let is_error = obj
                .get("is_error")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let content = match obj.get("content") {
                Some(Value::String(s)) => s.clone(),
                Some(other) => serde_json::to_string(other).unwrap_or_default(),
                None => String::new(),
            };
            let ev_type = if is_error {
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
            ev.exit_code = is_error.then_some(1);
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
        Some(Value::String(s)) if !s.is_empty() => out.push(RawAdapterEvent {
            span_id: format!("claude:{uuid}"),
            parent_span_id: None,
            ts: ts.to_owned(),
            source: "claude".to_owned(),
            actor,
            event_type: EventType::Message,
            tool_name: None,
            exit_code: None,
            tokens: None,
            duration_ms: None,
            raw_content: s.clone(),
            reasoning: None,
        }),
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

fn parse_claude_records(text: &str) -> Vec<Map<String, Value>> {
    text.lines()
        .filter(|ln| !ln.trim().is_empty())
        .filter_map(|ln| match serde_json::from_str::<Value>(ln) {
            Ok(Value::Object(m)) => Some(m),
            _ => None,
        })
        .collect()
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
            let raw = fs::read_to_string(&path).unwrap_or_default();
            let records = parse_claude_records(&raw);
            let cwd = records
                .iter()
                .find_map(|r| r.get("cwd").and_then(Value::as_str))
                .map(PathBuf::from);
            let updated_at = records
                .iter()
                .rev()
                .find_map(|r| r.get("timestamp").and_then(Value::as_str))
                .unwrap_or("")
                .to_owned();
            let title = records
                .iter()
                .find_map(|r| {
                    if r.get("type").and_then(Value::as_str) == Some("user") {
                        r.get("message")
                            .and_then(Value::as_object)
                            .and_then(|m| m.get("content"))
                            .and_then(Value::as_str)
                            .map(|s| truncate_chars(s.trim(), 120))
                    } else {
                        None
                    }
                })
                .unwrap_or_else(|| stem.to_owned());
            sessions.push(DiscoveredSession {
                source: "claude".to_owned(),
                native_id: stem.to_owned(),
                title,
                cwd,
                updated_at,
            });
        }
        Ok(sessions)
    }

    fn load_session(&self, native_id: &str) -> Result<SourceSession, AdapterError> {
        let path = self.find_session_file(native_id)?;
        let raw_vec = fs::read(&path)
            .map_err(|e| AdapterError::SourceIo(format!("read claude session failed: {e}")))?;
        let raw_bytes = Bytes::from(raw_vec);
        let text = String::from_utf8_lossy(&raw_bytes);
        let records = parse_claude_records(&text);

        let mut events = Vec::new();
        let mut models = Vec::new();
        let mut cwd = None;
        let mut branch = None;
        let mut created_at = String::new();
        let mut updated_at = String::new();

        for (idx, rec) in records.iter().enumerate() {
            if cwd.is_none()
                && let Some(c) = rec.get("cwd").and_then(Value::as_str)
            {
                cwd = Some(PathBuf::from(c));
            }
            if branch.is_none()
                && let Some(b) = rec.get("gitBranch").and_then(Value::as_str)
            {
                branch = Some(b.to_owned());
            }
            let ts = rec.get("timestamp").and_then(Value::as_str).unwrap_or("");
            if !ts.is_empty() {
                if created_at.is_empty() {
                    ts.clone_into(&mut created_at);
                }
                ts.clone_into(&mut updated_at);
            }
            let uuid = rec
                .get("uuid")
                .and_then(Value::as_str)
                .map_or_else(|| format!("line-{idx}"), str::to_owned);
            let Some(msg) = rec.get("message").and_then(Value::as_object) else {
                continue;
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
            extract_claude_content(msg, ts, &uuid, actor, &mut events);
        }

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
            repo_id: None,
            branch,
            base_commit: None,
            final_commit: None,
            created_at,
            updated_at,
            models,
            linked_native_ids: Vec::new(),
            first_user_text,
            outcome: "success".to_owned(),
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
