use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use bytes::Bytes;
use chrono::{DateTime, SecondsFormat, Utc};
use rusqlite::{Connection, OptionalExtension};
use serde::Serialize;
use serde_json::{Map, Value};
use tv_spec::{Actor, EventType, SafeFilename};

use crate::hash::{safe_id_part, sha256_digest, sort_json_keys, truncate_chars};
use crate::sqlite_snapshot::{
    DEFAULT_BACKUP_MAX_BYTES, TableColumns, with_readonly_sqlite_snapshot,
};
use crate::{
    AdapterError, DiscoveredSession, RawAdapterEvent, RawArtifactPayload, SourceAdapter,
    SourceSession, numeric_exit_code, outcome_from_events,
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
            backup_max_bytes: DEFAULT_BACKUP_MAX_BYTES,
        }
    }

    #[must_use]
    pub const fn with_backup_max_bytes(mut self, max_bytes: u64) -> Self {
        self.backup_max_bytes = max_bytes;
        self
    }

    #[must_use]
    pub const fn backup_max_bytes(&self) -> u64 {
        self.backup_max_bytes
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
    #[serde(skip_serializing_if = "Option::is_none")]
    parent_id: Option<String>,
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

fn session_columns(conn: &Connection) -> Result<TableColumns, AdapterError> {
    let columns = TableColumns::inspect(conn, "session")?;
    if !columns.has("id") {
        return Err(AdapterError::SourceIo("missing OpenCode session.id".into()));
    }
    Ok(columns)
}

fn query_opencode_session(conn: &Connection, session_id: &str) -> Result<LoadedOc, AdapterError> {
    let columns = session_columns(conn)?;
    let fields = columns.projection(&[
        "project_id",
        "directory",
        "title",
        "model",
        "time_created",
        "time_updated",
        "parent_id",
    ]);
    let session = conn
        .query_row(
            &format!("SELECT id, {fields} FROM session WHERE id = ?1"),
            [session_id],
            |r| {
                Ok(OcSessionRow {
                    id: r.get(0)?,
                    project_id: r.get::<_, Option<String>>(1)?.unwrap_or_default(),
                    directory: r.get::<_, Option<String>>(2)?.unwrap_or_default(),
                    title: r.get::<_, Option<String>>(3)?.unwrap_or_default(),
                    model: r.get(4)?,
                    time_created: r.get::<_, Option<i64>>(5)?.unwrap_or_default(),
                    time_updated: r.get::<_, Option<i64>>(6)?.unwrap_or_default(),
                    parent_id: r
                        .get::<_, Option<String>>(7)?
                        .filter(|s| !s.trim().is_empty()),
                })
            },
        )
        .optional()?
        .ok_or_else(|| {
            AdapterError::NotFound(format!("OpenCode session not found: {session_id}"))
        })?;

    let clock = TableColumns::inspect(conn, "message")?.optional("time_created");
    let mut stmt = conn.prepare(&format!(
        "SELECT id, {clock}, data FROM message \
         WHERE session_id = ?1 ORDER BY {clock} ASC, id ASC"
    ))?;
    let messages = stmt
        .query_map([session_id], |r| {
            Ok(OcMessageRow {
                id: r.get(0)?,
                time_created: r.get::<_, Option<i64>>(1)?.unwrap_or_default(),
                data: r.get(2)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;

    let parts = TableColumns::inspect(conn, "part")?;
    let clock = parts.optional("time_created");
    let belongs_to_session = if parts.has("session_id") {
        "session_id = ?1"
    } else {
        "message_id IN (SELECT id FROM message WHERE session_id = ?1)"
    };
    let mut stmt = conn.prepare(&format!(
        "SELECT id, message_id, {clock}, data FROM part \
         WHERE {belongs_to_session} ORDER BY {clock} ASC, id ASC"
    ))?;
    let parts = stmt
        .query_map([session_id], |r| {
            Ok(OcPartRow {
                id: r.get(0)?,
                message_id: r.get(1)?,
                time_created: r.get::<_, Option<i64>>(2)?.unwrap_or_default(),
                data: r.get(3)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;

    Ok(LoadedOc {
        session,
        messages,
        parts,
    })
}

fn tool_exit_code(state: &Map<String, Value>) -> Option<i32> {
    let code = |obj: &Map<String, Value>| {
        obj.get("exit_code")
            .or_else(|| obj.get("exitCode"))
            .or_else(|| obj.get("exit"))
            .and_then(numeric_exit_code)
    };
    code(state).or_else(|| code(state.get("metadata")?.as_object()?))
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
            [s.get("output"), s.get("error")]
                .into_iter()
                .flatten()
                .find(|value| !value.is_null() && value.as_str() != Some(""))
        })
        .map(|value| {
            value
                .as_str()
                .map_or_else(|| value.to_string(), str::to_owned)
        })
        .unwrap_or_default();
    let failed = matches!(status, "error" | "failed");
    let exit_code = state
        .and_then(tool_exit_code)
        .or_else(|| tool_exit_code(obj))
        .or_else(|| (failed || status == "completed").then_some(i32::from(failed)));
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
    if !output.is_empty() || exit_code.is_some() {
        let is_err = failed || exit_code.is_some_and(|code| code != 0);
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
            exit_code,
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
    let mut failures = Vec::new();
    for (index, msg) in messages.iter().enumerate() {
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
        roles.insert(msg.id.as_str(), (index, actor));
        if let Some(error) = obj
            .get("error")
            .filter(|value| !value.is_null() && value.as_bool() != Some(false))
        {
            let at = obj
                .get("time")
                .and_then(|time| time.get("completed"))
                .and_then(Value::as_i64)
                .unwrap_or(msg.time_created);
            failures.push((
                index,
                RawAdapterEvent {
                    span_id: format!("opencode:error:{}", msg.id),
                    parent_span_id: None,
                    ts: epoch_auto_to_iso(at),
                    source: "opencode".to_owned(),
                    actor,
                    event_type: EventType::Error,
                    tool_name: None,
                    exit_code: None,
                    tokens: None,
                    duration_ms: None,
                    raw_content: error
                        .as_str()
                        .map_or_else(|| error.to_string(), str::to_owned),
                    reasoning: None,
                },
            ));
        }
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
    let mut failures = failures.into_iter().peekable();
    for part in parts {
        let (index, actor) = roles
            .get(part.message_id.as_str())
            .copied()
            .unwrap_or((0, Actor::Assistant));
        while let Some((_, error)) = failures.next_if(|(failed_at, _)| *failed_at < index) {
            events.push(error);
        }
        push_opencode_part(part, actor, &mut events);
    }
    events.extend(failures.map(|(_, event)| event));
    events
}

fn push_opencode_part(part: &OcPartRow, actor: Actor, events: &mut Vec<RawAdapterEvent>) {
    let obj = parse_obj(&part.data);
    let ptype = obj.get("type").and_then(Value::as_str).unwrap_or("");
    let ts = epoch_auto_to_iso(part.time_created);
    match ptype {
        "text" | "error" => {
            let txt = obj
                .get("text")
                .or_else(|| obj.get("message"))
                .and_then(Value::as_str)
                .unwrap_or_default();
            if !txt.is_empty() || ptype == "error" {
                events.push(RawAdapterEvent {
                    span_id: format!("opencode:{}", part.id),
                    parent_span_id: None,
                    ts,
                    source: "opencode".to_owned(),
                    actor,
                    event_type: if ptype == "error" {
                        EventType::Error
                    } else {
                        EventType::Message
                    },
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
        "tool" => push_opencode_tool_events(part, &obj, ts, events),
        _ => {}
    }
}

impl SourceAdapter for OpenCodeAdapter {
    fn source_name(&self) -> &'static str {
        "opencode"
    }

    fn discover(&self) -> Result<Vec<DiscoveredSession>, AdapterError> {
        with_readonly_sqlite_snapshot(&self.db_path, self.backup_max_bytes, |conn| {
            let columns = session_columns(conn)?;
            let fields = columns.projection(&["title", "directory", "time_updated"]);
            let clock = columns.optional("time_updated");
            let mut stmt = conn.prepare(&format!(
                "SELECT id, {fields} FROM session ORDER BY {clock} DESC, id ASC"
            ))?;
            let rows = stmt
                .query_map([], |r| {
                    let dir: Option<String> = r.get(2)?;
                    let updated = r.get::<_, Option<i64>>(3)?.unwrap_or_default();
                    Ok(DiscoveredSession {
                        source: "opencode".to_owned(),
                        native_id: r.get(0)?,
                        title: r.get::<_, Option<String>>(1)?.unwrap_or_default(),
                        cwd: dir.filter(|s| !s.is_empty()).map(PathBuf::from),
                        repo_id: None,
                        updated_at: epoch_auto_to_iso(updated),
                    })
                })?
                .collect::<Result<Vec<_>, _>>()?;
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

        let cwd =
            (!loaded.session.directory.is_empty()).then(|| PathBuf::from(loaded.session.directory));
        let repo_id = cwd.as_deref().and_then(crate::infer_repo_id_from_cwd);
        let parent_id = loaded.session.parent_id;
        let parent_session_id = parent_id.as_deref().map(|id| format!("opencode:{id}"));
        let linked_native_ids = parent_id
            .into_iter()
            .map(|id| ("opencode".to_owned(), id))
            .collect();

        Ok(SourceSession {
            source: "opencode".to_owned(),
            native_id: loaded.session.id.clone(),
            title: truncate_chars(&loaded.session.title, 200),
            cwd,
            repo_id,
            branch: None,
            base_commit: None,
            final_commit: None,
            created_at: epoch_auto_to_iso(loaded.session.time_created),
            updated_at: epoch_auto_to_iso(loaded.session.time_updated),
            models,
            linked_native_ids,
            parent_session_id,
            first_user_text,
            outcome: outcome_from_events(&events),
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
