use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use bytes::Bytes;
use chrono::{DateTime, SecondsFormat, Utc};
use rusqlite::{Connection, OptionalExtension};
use serde::Serialize;
use serde_json::{Map, Value};
use tv_spec::{Actor, EventType, SafeFilename};

use crate::hash::{safe_id_part, sha256_digest, sort_json_keys, truncate_chars};
use crate::sqlite_snapshot::{DEFAULT_BACKUP_MAX_BYTES, with_readonly_sqlite_snapshot};
use crate::{
    AdapterError, DiscoveredSession, RawAdapterEvent, RawArtifactPayload, SourceAdapter,
    SourceSession,
};

#[derive(Debug, Clone)]
pub struct OpenCodeAdapter {
    db_path: PathBuf,
    backup_max_bytes: u64,
}

impl OpenCodeAdapter {
    #[must_use]
    pub fn new(db_path: PathBuf) -> Self {
        Self {
            db_path,
            backup_max_bytes: DEFAULT_BACKUP_MAX_BYTES.max(1024 * 1024 * 1024),
        }
    }

    #[must_use]
    pub fn db_path(&self) -> &Path {
        &self.db_path
    }
}

#[derive(Debug, Serialize)]
struct OcSessionRow {
    id: String,
    project_id: String,
    directory: String,
    title: String,
    model: Option<String>,
    time_created: i64,
    time_updated: i64,
}

#[derive(Debug, Serialize)]
struct OcMessageRow {
    id: String,
    time_created: i64,
    data: String,
}

#[derive(Debug, Serialize)]
struct OcPartRow {
    id: String,
    message_id: String,
    time_created: i64,
    data: String,
}

struct LoadedOc {
    session: OcSessionRow,
    messages: Vec<OcMessageRow>,
    parts: Vec<OcPartRow>,
}

fn epoch_auto_to_iso(ts: i64) -> String {
    if ts <= 0 {
        return String::new();
    }
    let dt = if ts > 1_000_000_000_000 {
        DateTime::<Utc>::from_timestamp_millis(ts)
    } else {
        DateTime::<Utc>::from_timestamp(ts, 0)
    };
    dt.map_or_else(String::new, |d| {
        d.to_rfc3339_opts(SecondsFormat::Secs, true)
    })
}

fn parse_obj(raw: &str) -> Map<String, Value> {
    match serde_json::from_str::<Value>(raw) {
        Ok(Value::Object(m)) => m,
        _ => Map::new(),
    }
}

fn query_opencode_session(conn: &Connection, session_id: &str) -> Result<LoadedOc, AdapterError> {
    let map_err = |e: rusqlite::Error| AdapterError::SourceIo(e.to_string());
    let session = conn
        .query_row(
            "SELECT id, project_id, directory, title, model, time_created, time_updated \
             FROM session WHERE id = ?1",
            [session_id],
            |r| {
                Ok(OcSessionRow {
                    id: r.get(0)?,
                    project_id: r.get(1)?,
                    directory: r.get::<_, Option<String>>(2)?.unwrap_or_default(),
                    title: r.get::<_, Option<String>>(3)?.unwrap_or_default(),
                    model: r.get(4)?,
                    time_created: r.get(5)?,
                    time_updated: r.get(6)?,
                })
            },
        )
        .optional()
        .map_err(map_err)?
        .ok_or_else(|| {
            AdapterError::NotFound(format!("OpenCode session not found: {session_id}"))
        })?;

    let mut stmt = conn
        .prepare(
            "SELECT id, time_created, data FROM message \
             WHERE session_id = ?1 ORDER BY time_created ASC, id ASC",
        )
        .map_err(map_err)?;
    let messages = stmt
        .query_map([session_id], |r| {
            Ok(OcMessageRow {
                id: r.get(0)?,
                time_created: r.get(1)?,
                data: r.get(2)?,
            })
        })
        .map_err(map_err)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(map_err)?;

    let mut stmt = conn
        .prepare(
            "SELECT id, message_id, time_created, data FROM part \
             WHERE session_id = ?1 ORDER BY time_created ASC, id ASC",
        )
        .map_err(map_err)?;
    let parts = stmt
        .query_map([session_id], |r| {
            Ok(OcPartRow {
                id: r.get(0)?,
                message_id: r.get(1)?,
                time_created: r.get(2)?,
                data: r.get(3)?,
            })
        })
        .map_err(map_err)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(map_err)?;

    Ok(LoadedOc {
        session,
        messages,
        parts,
    })
}

fn push_opencode_tool_events(
    part: &OcPartRow,
    obj: &Map<String, Value>,
    ts: String,
    events: &mut Vec<RawAdapterEvent>,
) {
    let tool_name = obj
        .get("tool")
        .and_then(Value::as_str)
        .unwrap_or("tool")
        .to_owned();
    let state = obj.get("state").and_then(Value::as_object);
    let status = state
        .and_then(|s| s.get("status"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let input = state
        .and_then(|s| s.get("input"))
        .and_then(|v| serde_json::to_string(v).ok())
        .unwrap_or_default();
    let output = state
        .and_then(|s| {
            let out_val = s.get("output").filter(|v| match v {
                Value::Null => false,
                Value::String(text) => !text.is_empty(),
                _ => true,
            });
            out_val.or_else(|| {
                s.get("error").filter(|v| match v {
                    Value::Null => false,
                    Value::String(text) => !text.is_empty(),
                    _ => true,
                })
            })
        })
        .and_then(|v| match v {
            Value::String(s) => Some(s.clone()),
            other => serde_json::to_string(other).ok(),
        })
        .unwrap_or_default();
    let call_span = format!("opencode:call:{}", part.id);
    events.push(RawAdapterEvent {
        span_id: call_span.clone(),
        parent_span_id: None,
        ts: ts.clone(),
        source: "opencode".to_owned(),
        actor: Actor::Assistant,
        event_type: EventType::ToolCall,
        tool_name: Some(tool_name.clone()),
        exit_code: None,
        tokens: None,
        duration_ms: None,
        raw_content: input,
        reasoning: None,
    });
    if !output.is_empty() || status == "error" {
        let is_err = status == "error";
        events.push(RawAdapterEvent {
            span_id: format!("opencode:out:{}", part.id),
            parent_span_id: Some(call_span),
            ts,
            source: "opencode".to_owned(),
            actor: Actor::Tool,
            event_type: if is_err {
                EventType::Error
            } else {
                EventType::ToolResult
            },
            tool_name: Some(tool_name),
            exit_code: is_err.then_some(1),
            tokens: None,
            duration_ms: None,
            raw_content: output,
            reasoning: None,
        });
    }
}

fn build_opencode_events(
    messages: &[OcMessageRow],
    parts: &[OcPartRow],
    models: &mut Vec<String>,
) -> Vec<RawAdapterEvent> {
    let mut roles = BTreeMap::new();
    for msg in messages {
        let obj = parse_obj(&msg.data);
        let role = obj
            .get("role")
            .and_then(Value::as_str)
            .unwrap_or("assistant");
        let actor = match role {
            "user" => Actor::User,
            "assistant" => Actor::Assistant,
            _ => Actor::System,
        };
        roles.insert(msg.id.as_str(), actor);
        if let Some(m) = obj
            .get("modelID")
            .or_else(|| obj.get("model"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            && !models.iter().any(|existing| existing == m)
        {
            models.push(m.to_owned());
        }
    }

    let mut events = Vec::new();
    for part in parts {
        let obj = parse_obj(&part.data);
        let ptype = obj.get("type").and_then(Value::as_str).unwrap_or("");
        let ts = epoch_auto_to_iso(part.time_created);
        let actor = roles
            .get(part.message_id.as_str())
            .copied()
            .unwrap_or(Actor::Assistant);
        match ptype {
            "text" => {
                if let Some(txt) = obj.get("text").and_then(Value::as_str)
                    && !txt.is_empty()
                {
                    events.push(RawAdapterEvent {
                        span_id: format!("opencode:{}", part.id),
                        parent_span_id: None,
                        ts,
                        source: "opencode".to_owned(),
                        actor,
                        event_type: EventType::Message,
                        tool_name: None,
                        exit_code: None,
                        tokens: None,
                        duration_ms: None,
                        raw_content: txt.to_owned(),
                        reasoning: None,
                    });
                }
            }
            "reasoning" => {
                if let Some(txt) = obj.get("text").and_then(Value::as_str)
                    && !txt.is_empty()
                {
                    events.push(RawAdapterEvent {
                        span_id: format!("opencode:{}", part.id),
                        parent_span_id: None,
                        ts,
                        source: "opencode".to_owned(),
                        actor: Actor::Assistant,
                        event_type: EventType::Message,
                        tool_name: None,
                        exit_code: None,
                        tokens: None,
                        duration_ms: None,
                        raw_content: String::new(),
                        reasoning: Some(txt.to_owned()),
                    });
                }
            }
            "tool" => push_opencode_tool_events(part, &obj, ts, &mut events),
            _ => {}
        }
    }
    events
}

impl SourceAdapter for OpenCodeAdapter {
    fn source_name(&self) -> &'static str {
        "opencode"
    }

    fn discover(&self) -> Result<Vec<DiscoveredSession>, AdapterError> {
        with_readonly_sqlite_snapshot(&self.db_path, self.backup_max_bytes, |conn| {
            let map_err = |e: rusqlite::Error| AdapterError::SourceIo(e.to_string());
            let mut stmt = conn
                .prepare(
                    "SELECT id, title, directory, time_updated FROM session \
                     ORDER BY time_updated DESC, id ASC",
                )
                .map_err(map_err)?;
            let rows = stmt
                .query_map([], |r| {
                    let dir: Option<String> = r.get(2)?;
                    let updated: i64 = r.get(3)?;
                    Ok(DiscoveredSession {
                        source: "opencode".to_owned(),
                        native_id: r.get(0)?,
                        title: r.get::<_, Option<String>>(1)?.unwrap_or_default(),
                        cwd: dir.filter(|s| !s.is_empty()).map(PathBuf::from),
                        updated_at: epoch_auto_to_iso(updated),
                    })
                })
                .map_err(map_err)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(map_err)?;
            Ok(rows)
        })
    }

    fn load_session(&self, native_id: &str) -> Result<SourceSession, AdapterError> {
        let loaded = with_readonly_sqlite_snapshot(&self.db_path, self.backup_max_bytes, |conn| {
            query_opencode_session(conn, native_id)
        })?;

        let mut models = loaded
            .session
            .model
            .clone()
            .filter(|m| !m.is_empty())
            .into_iter()
            .collect::<Vec<_>>();
        let events = build_opencode_events(&loaded.messages, &loaded.parts, &mut models);

        let raw_export = serde_json::json!({
            "schema": "opencode_export_v0.1",
            "session": loaded.session,
            "messages": loaded.messages,
            "parts": loaded.parts,
        });
        let mut raw_text = serde_json::to_string_pretty(&sort_json_keys(raw_export))
            .map_err(|e| AdapterError::MalformedRecord(e.to_string()))?;
        raw_text.push('\n');
        let raw_bytes = Bytes::from(raw_text.into_bytes());
        let raw_sha256 = sha256_digest(&raw_bytes)?;
        let raw_filename = SafeFilename::parse(format!(
            "opencode_{}.json",
            safe_id_part(&loaded.session.id)
        ))?;

        let first_user_text = events
            .iter()
            .find(|e| e.actor == Actor::User && !e.raw_content.is_empty())
            .map_or_else(String::new, |e| e.raw_content.clone());

        Ok(SourceSession {
            source: "opencode".to_owned(),
            native_id: loaded.session.id.clone(),
            title: truncate_chars(&loaded.session.title, 200),
            cwd: (!loaded.session.directory.is_empty())
                .then(|| PathBuf::from(loaded.session.directory)),
            repo_id: None,
            branch: None,
            base_commit: None,
            final_commit: None,
            created_at: epoch_auto_to_iso(loaded.session.time_created),
            updated_at: epoch_auto_to_iso(loaded.session.time_updated),
            models,
            linked_native_ids: Vec::new(),
            first_user_text,
            outcome: "success".to_owned(),
            raw_artifact: RawArtifactPayload {
                artifact_id: format!("opencode:{}", loaded.session.id),
                source: "opencode".to_owned(),
                storage_kind: "sqlite_export".to_owned(),
                source_path: self.db_path.clone(),
                raw_filename,
                raw_bytes,
                raw_sha256,
            },
            events,
        })
    }
}
