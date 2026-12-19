use std::path::{Path, PathBuf};

use bytes::Bytes;
use rusqlite::{Connection, OptionalExtension};
use serde::Serialize;
use serde_json::{Map, Value};
use tv_spec::{Actor, EventType, SafeFilename};

use crate::hash::{duration_ms_between, safe_id_part, sha256_digest, sort_json_keys};
use crate::sqlite_snapshot::{DEFAULT_BACKUP_MAX_BYTES, with_readonly_sqlite_snapshot};
use crate::{
    AdapterError, DiscoveredSession, RawAdapterEvent, RawArtifactPayload, SourceAdapter,
    SourceSession,
};

#[derive(Debug, Clone)]
pub struct T3Adapter {
    db_path: PathBuf,
    backup_max_bytes: u64,
}

impl T3Adapter {
    #[must_use]
    pub fn new(db_path: PathBuf) -> Self {
        Self {
            db_path,
            backup_max_bytes: DEFAULT_BACKUP_MAX_BYTES,
        }
    }

    #[must_use]
    pub fn with_backup_max_bytes(mut self, max_bytes: u64) -> Self {
        self.backup_max_bytes = max_bytes;
        self
    }

    #[must_use]
    pub fn db_path(&self) -> &Path {
        &self.db_path
    }
}

#[derive(Debug, Serialize)]
struct T3ThreadRow {
    thread_id: String,
    project_id: String,
    title: String,
    default_provider: String,
    runtime_mode: String,
    interaction_mode: String,
    active_provider_thread_id: Option<String>,
    created_at: String,
    updated_at: String,
    archived_at: Option<String>,
    deleted_at: Option<String>,
    payload_json: String,
}

#[derive(Debug, Serialize)]
struct T3ProjectRow {
    project_id: String,
    title: String,
    workspace_root: String,
}

#[derive(Debug, Serialize)]
struct T3ProviderThreadRow {
    provider_thread_id: String,
    provider: String,
    status: String,
    payload_json: String,
}

#[derive(Debug, Serialize)]
struct T3RunRow {
    run_id: String,
    ordinal: i64,
    provider: String,
    provider_thread_id: Option<String>,
    status: String,
    requested_at: String,
    completed_at: Option<String>,
    payload_json: String,
}

#[derive(Debug, Serialize)]
struct T3MessageRow {
    message_id: String,
    run_id: Option<String>,
    role: String,
    created_at: String,
    updated_at: String,
    payload_json: String,
}

#[derive(Debug, Serialize)]
struct T3TurnItemRow {
    turn_item_id: String,
    run_id: Option<String>,
    parent_item_id: Option<String>,
    ordinal: i64,
    r#type: String,
    payload_json: String,
}

struct LoadedT3 {
    thread: T3ThreadRow,
    project: Option<T3ProjectRow>,
    provider_threads: Vec<T3ProviderThreadRow>,
    runs: Vec<T3RunRow>,
    messages: Vec<T3MessageRow>,
    turn_items: Vec<T3TurnItemRow>,
}

fn parse_json_obj(raw: &str) -> Map<String, Value> {
    if raw.is_empty() {
        return Map::new();
    }
    match serde_json::from_str::<Value>(raw) {
        Ok(Value::Object(map)) => map,
        _ => Map::new(),
    }
}

fn stringify_val(val: Option<&Value>) -> String {
    match val {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(other) => serde_json::to_string(other).unwrap_or_default(),
    }
}

struct EventParts {
    actor: Actor,
    event_type: EventType,
    tool_name: Option<String>,
    exit_code: Option<i32>,
    content: String,
    reasoning: Option<String>,
}

fn item_to_parts(row: &T3TurnItemRow, payload: &Map<String, Value>) -> EventParts {
    match row.r#type.as_str() {
        "user_message" | "assistant_message" => EventParts {
            actor: if row.r#type == "user_message" {
                Actor::User
            } else {
                Actor::Assistant
            },
            event_type: EventType::Message,
            tool_name: None,
            exit_code: None,
            content: stringify_val(payload.get("text")),
            reasoning: None,
        },
        "command_execution" => {
            let cmd = stringify_val(payload.get("input").or_else(|| payload.get("title")));
            let out = stringify_val(payload.get("output"));
            let exit_code = payload
                .get("exitCode")
                .and_then(Value::as_i64)
                .and_then(|v| i32::try_from(v).ok());
            let body = if cmd.is_empty() {
                out
            } else {
                format!("$ {cmd}\n{out}").trim().to_owned()
            };
            let event_type = if exit_code.is_some_and(|c| c != 0) {
                EventType::Error
            } else {
                EventType::ToolResult
            };
            EventParts {
                actor: Actor::Tool,
                event_type,
                tool_name: Some("command_execution".to_owned()),
                exit_code,
                content: body,
                reasoning: None,
            }
        }
        "file_change" | "dynamic_tool" | "web_search" => {
            let summary = payload
                .get("title")
                .or_else(|| payload.get("input"))
                .or_else(|| payload.get("output"));
            let content = summary.map_or_else(
                || serde_json::to_string(payload).unwrap_or_default(),
                |v| stringify_val(Some(v)),
            );
            EventParts {
                actor: Actor::Tool,
                event_type: EventType::ToolCall,
                tool_name: Some(row.r#type.clone()),
                exit_code: None,
                content,
                reasoning: None,
            }
        }
        "error" => {
            let content = payload.get("message").map_or_else(
                || serde_json::to_string(payload).unwrap_or_default(),
                |v| stringify_val(Some(v)),
            );
            EventParts {
                actor: Actor::System,
                event_type: EventType::Error,
                tool_name: None,
                exit_code: None,
                content,
                reasoning: None,
            }
        }
        "reasoning" => {
            let text = stringify_val(payload.get("text").or_else(|| payload.get("summary")));
            EventParts {
                actor: Actor::Assistant,
                event_type: EventType::Message,
                tool_name: None,
                exit_code: None,
                content: String::new(),
                reasoning: (!text.is_empty()).then_some(text),
            }
        }
        other => {
            let content = payload
                .get("message")
                .or_else(|| payload.get("text"))
                .or_else(|| payload.get("title"))
                .map_or_else(|| other.to_owned(), |v| stringify_val(Some(v)));
            EventParts {
                actor: Actor::System,
                event_type: EventType::Message,
                tool_name: None,
                exit_code: None,
                content,
                reasoning: None,
            }
        }
    }
}

fn extract_linked_ids(provider_rows: &[T3ProviderThreadRow]) -> Vec<(String, String)> {
    let mut links = Vec::new();
    for row in provider_rows {
        let payload = parse_json_obj(&row.payload_json);
        let Some(ref_obj) = payload.get("nativeThreadRef").and_then(Value::as_object) else {
            continue;
        };
        let strength = ref_obj.get("strength").and_then(Value::as_str);
        let native_id = ref_obj.get("nativeId").and_then(Value::as_str);
        if strength == Some("strong")
            && let Some(id) = native_id.filter(|s| !s.is_empty())
        {
            let pair = (row.provider.clone(), id.to_owned());
            if !links.contains(&pair) {
                links.push(pair);
            }
        }
    }
    links
}

fn extract_models(thread_payload: &Map<String, Value>, runs: &[T3RunRow]) -> Vec<String> {
    let mut models = Vec::new();
    if let Some(m) = thread_payload
        .get("modelSelection")
        .and_then(Value::as_object)
        .and_then(|ms| ms.get("model"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        models.push(m.to_owned());
    }
    for run in runs {
        let rp = parse_json_obj(&run.payload_json);
        let candidate = rp
            .get("model")
            .and_then(Value::as_str)
            .or_else(|| {
                rp.get("modelSelection")
                    .and_then(Value::as_object)
                    .and_then(|ms| ms.get("model"))
                    .and_then(Value::as_str)
            })
            .filter(|s| !s.is_empty());
        if let Some(model) = candidate
            && !models.iter().any(|existing| existing == model)
        {
            models.push(model.to_owned());
        }
    }
    models
}

fn derive_outcome(runs: &[T3RunRow], thread_payload: &Map<String, Value>) -> String {
    let last_status = runs.last().map(|r| r.status.as_str());
    if last_status == Some("failed") {
        return "failed".to_owned();
    }
    if thread_payload
        .get("settledAt")
        .is_some_and(|v| !v.is_null() && v.as_str().is_none_or(|s| !s.is_empty()))
        || last_status == Some("completed")
    {
        return "success".to_owned();
    }
    "in_progress".to_owned()
}

fn build_t3_events(items: &[T3TurnItemRow], messages: &[T3MessageRow]) -> Vec<RawAdapterEvent> {
    if !items.is_empty() {
        return items
            .iter()
            .map(|row| {
                let payload = parse_json_obj(&row.payload_json);
                let parts = item_to_parts(row, &payload);
                let ts = payload
                    .get("startedAt")
                    .or_else(|| payload.get("completedAt"))
                    .or_else(|| payload.get("updatedAt"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                let dur = duration_ms_between(
                    payload.get("startedAt").and_then(Value::as_str),
                    payload.get("completedAt").and_then(Value::as_str),
                );
                RawAdapterEvent {
                    span_id: format!("t3:{}", row.turn_item_id),
                    parent_span_id: row.parent_item_id.as_ref().map(|p| format!("t3:{p}")),
                    ts,
                    source: "t3".to_owned(),
                    actor: parts.actor,
                    event_type: parts.event_type,
                    tool_name: parts.tool_name,
                    exit_code: parts.exit_code,
                    tokens: None,
                    duration_ms: dur,
                    raw_content: parts.content,
                    reasoning: parts.reasoning,
                }
            })
            .collect();
    }

    messages
        .iter()
        .map(|row| {
            let payload = parse_json_obj(&row.payload_json);
            let actor = match row.role.as_str() {
                "user" => Actor::User,
                "assistant" => Actor::Assistant,
                _ => Actor::System,
            };
            RawAdapterEvent {
                span_id: format!("t3:{}", row.message_id),
                parent_span_id: None,
                ts: row.created_at.clone(),
                source: "t3".to_owned(),
                actor,
                event_type: EventType::Message,
                tool_name: None,
                exit_code: None,
                tokens: None,
                duration_ms: None,
                raw_content: stringify_val(payload.get("text")),
                reasoning: None,
            }
        })
        .collect()
}

fn query_t3_messages_and_items(
    conn: &Connection,
    thread_id: &str,
) -> Result<(Vec<T3MessageRow>, Vec<T3TurnItemRow>), AdapterError> {
    let map_err = |e: rusqlite::Error| AdapterError::SourceIo(e.to_string());
    let mut stmt = conn
        .prepare(
            "SELECT message_id, run_id, role, created_at, updated_at, payload_json \
             FROM orchestration_v2_projection_messages \
             WHERE thread_id = ?1 ORDER BY created_at ASC, message_id ASC",
        )
        .map_err(map_err)?;
    let messages = stmt
        .query_map([thread_id], |r| {
            Ok(T3MessageRow {
                message_id: r.get(0)?,
                run_id: r.get(1)?,
                role: r.get(2)?,
                created_at: r.get(3)?,
                updated_at: r.get(4)?,
                payload_json: r.get(5)?,
            })
        })
        .map_err(map_err)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(map_err)?;

    let mut stmt = conn
        .prepare(
            "SELECT turn_item_id, run_id, parent_item_id, ordinal, type, payload_json \
             FROM orchestration_v2_projection_turn_items \
             WHERE thread_id = ?1 ORDER BY ordinal ASC, turn_item_id ASC",
        )
        .map_err(map_err)?;
    let turn_items = stmt
        .query_map([thread_id], |r| {
            Ok(T3TurnItemRow {
                turn_item_id: r.get(0)?,
                run_id: r.get(1)?,
                parent_item_id: r.get(2)?,
                ordinal: r.get(3)?,
                r#type: r.get(4)?,
                payload_json: r.get(5)?,
            })
        })
        .map_err(map_err)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(map_err)?;
    Ok((messages, turn_items))
}

fn query_t3_thread(conn: &Connection, thread_id: &str) -> Result<LoadedT3, AdapterError> {
    let map_err = |e: rusqlite::Error| AdapterError::SourceIo(e.to_string());
    let thread = conn
        .query_row(
            "SELECT thread_id, project_id, title, default_provider, runtime_mode, \
             interaction_mode, active_provider_thread_id, created_at, updated_at, \
             archived_at, deleted_at, payload_json \
             FROM orchestration_v2_projection_threads WHERE thread_id = ?1",
            [thread_id],
            |r| {
                Ok(T3ThreadRow {
                    thread_id: r.get(0)?,
                    project_id: r.get(1)?,
                    title: r.get(2)?,
                    default_provider: r.get(3)?,
                    runtime_mode: r.get(4)?,
                    interaction_mode: r.get(5)?,
                    active_provider_thread_id: r.get(6)?,
                    created_at: r.get(7)?,
                    updated_at: r.get(8)?,
                    archived_at: r.get(9)?,
                    deleted_at: r.get(10)?,
                    payload_json: r.get(11)?,
                })
            },
        )
        .optional()
        .map_err(map_err)?
        .ok_or_else(|| AdapterError::NotFound(format!("T3 thread not found: {thread_id}")))?;

    let project = conn
        .query_row(
            "SELECT project_id, title, workspace_root FROM projection_projects WHERE project_id = ?1",
            [&thread.project_id],
            |r| {
                Ok(T3ProjectRow {
                    project_id: r.get(0)?,
                    title: r.get(1)?,
                    workspace_root: r.get(2)?,
                })
            },
        )
        .optional()
        .map_err(map_err)?;

    let mut stmt = conn
        .prepare(
            "SELECT provider_thread_id, provider, status, payload_json \
             FROM orchestration_v2_projection_provider_threads WHERE thread_id = ?1 \
             ORDER BY first_run_ordinal ASC, provider_thread_id ASC",
        )
        .map_err(map_err)?;
    let provider_threads = stmt
        .query_map([thread_id], |r| {
            Ok(T3ProviderThreadRow {
                provider_thread_id: r.get(0)?,
                provider: r.get(1)?,
                status: r.get(2)?,
                payload_json: r.get(3)?,
            })
        })
        .map_err(map_err)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(map_err)?;

    let mut stmt = conn
        .prepare(
            "SELECT run_id, ordinal, provider, provider_thread_id, status, \
             requested_at, completed_at, payload_json \
             FROM orchestration_v2_projection_runs WHERE thread_id = ?1 ORDER BY ordinal ASC",
        )
        .map_err(map_err)?;
    let runs = stmt
        .query_map([thread_id], |r| {
            Ok(T3RunRow {
                run_id: r.get(0)?,
                ordinal: r.get(1)?,
                provider: r.get(2)?,
                provider_thread_id: r.get(3)?,
                status: r.get(4)?,
                requested_at: r.get(5)?,
                completed_at: r.get(6)?,
                payload_json: r.get(7)?,
            })
        })
        .map_err(map_err)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(map_err)?;

    let (messages, turn_items) = query_t3_messages_and_items(conn, thread_id)?;

    Ok(LoadedT3 {
        thread,
        project,
        provider_threads,
        runs,
        messages,
        turn_items,
    })
}

impl SourceAdapter for T3Adapter {
    fn source_name(&self) -> &'static str {
        "t3"
    }

    fn discover(&self) -> Result<Vec<DiscoveredSession>, AdapterError> {
        with_readonly_sqlite_snapshot(&self.db_path, self.backup_max_bytes, |conn| {
            let map_err = |e: rusqlite::Error| AdapterError::SourceIo(e.to_string());
            let mut stmt = conn
                .prepare(
                    "SELECT t.thread_id, t.title, p.workspace_root, t.updated_at \
                     FROM orchestration_v2_projection_threads t \
                     LEFT JOIN projection_projects p ON p.project_id = t.project_id \
                     WHERE t.deleted_at IS NULL \
                     ORDER BY t.updated_at DESC, t.thread_id ASC",
                )
                .map_err(map_err)?;
            let rows = stmt
                .query_map([], |r| {
                    let cwd: Option<String> = r.get(2)?;
                    Ok(DiscoveredSession {
                        source: "t3".to_owned(),
                        native_id: r.get(0)?,
                        title: r.get(1)?,
                        cwd: cwd.filter(|s| !s.is_empty()).map(PathBuf::from),
                        updated_at: r.get(3)?,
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
            query_t3_thread(conn, native_id)
        })?;

        let thread_payload = parse_json_obj(&loaded.thread.payload_json);
        let cwd = thread_payload
            .get("worktreePath")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .or_else(|| {
                loaded
                    .project
                    .as_ref()
                    .map(|p| PathBuf::from(&p.workspace_root))
                    .filter(|p| !p.as_os_str().is_empty())
            });

        let raw_export = serde_json::json!({
            "schema": "t3_v2_export_v0.1",
            "thread": loaded.thread,
            "project": loaded.project,
            "provider_threads": loaded.provider_threads,
            "runs": loaded.runs,
            "messages": loaded.messages,
            "turn_items": loaded.turn_items,
        });
        let sorted_export = sort_json_keys(raw_export);
        let mut raw_text = serde_json::to_string_pretty(&sorted_export)
            .map_err(|e| AdapterError::MalformedRecord(e.to_string()))?;
        raw_text.push('\n');
        let raw_bytes = Bytes::from(raw_text.into_bytes());
        let raw_sha256 = sha256_digest(&raw_bytes)?;
        let raw_filename = SafeFilename::parse(format!(
            "t3_{}.json",
            safe_id_part(&loaded.thread.thread_id)
        ))?;

        let events = build_t3_events(&loaded.turn_items, &loaded.messages);
        let first_user_text = events
            .iter()
            .find(|e| e.actor == Actor::User && !e.raw_content.is_empty())
            .map_or_else(String::new, |e| e.raw_content.clone());
        let models = extract_models(&thread_payload, &loaded.runs);
        let linked_native_ids = extract_linked_ids(&loaded.provider_threads);
        let outcome = derive_outcome(&loaded.runs, &thread_payload);
        let branch = thread_payload
            .get("branch")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);

        Ok(SourceSession {
            source: "t3".to_owned(),
            native_id: loaded.thread.thread_id.clone(),
            title: loaded.thread.title,
            cwd,
            repo_id: loaded.project.map(|p| p.title),
            branch,
            base_commit: None,
            final_commit: None,
            created_at: loaded.thread.created_at,
            updated_at: loaded.thread.updated_at,
            models,
            linked_native_ids,
            first_user_text,
            outcome,
            raw_artifact: RawArtifactPayload {
                artifact_id: format!("t3:{}", loaded.thread.thread_id),
                source: "t3".to_owned(),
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
