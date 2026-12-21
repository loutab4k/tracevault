use std::path::PathBuf;

use rusqlite::{Connection, OptionalExtension, Row};

use super::{
    LoadedT3, T3MessageRow, T3ProjectRow, T3ProviderThreadRow, T3RunRow, T3ThreadRow, T3TurnItemRow,
};
use crate::sqlite_snapshot::TableColumns;
use crate::{AdapterError, DiscoveredSession};

const THREADS: &str = "orchestration_v2_projection_threads";
const PROJECTS: &str = "projection_projects";
const PROVIDERS: &str = "orchestration_v2_projection_provider_threads";
const RUNS: &str = "orchestration_v2_projection_runs";
const MESSAGES: &str = "orchestration_v2_projection_messages";
const ITEMS: &str = "orchestration_v2_projection_turn_items";

fn text(row: &Row<'_>, index: usize) -> rusqlite::Result<String> {
    Ok(row.get::<_, Option<String>>(index)?.unwrap_or_default())
}

pub(super) fn discover(conn: &Connection) -> Result<Vec<DiscoveredSession>, AdapterError> {
    let threads = TableColumns::inspect(conn, THREADS)?;
    let projects = TableColumns::inspect(conn, PROJECTS)?;
    let (project_join, root) = if threads.has("project_id") && projects.has("project_id") {
        (
            "LEFT JOIN projection_projects p ON p.project_id = t.project_id",
            projects.optional("p.workspace_root"),
        )
    } else {
        ("", "NULL")
    };
    let title = threads.optional("t.title");
    let updated = threads.optional("t.updated_at");
    let deleted = threads.optional("t.deleted_at");
    let payload = threads.optional("t.payload_json");
    let mut stmt = conn.prepare(&format!(
        "SELECT t.thread_id, {title}, {root}, {updated}, {payload} FROM {THREADS} t \
         {project_join} WHERE {deleted} IS NULL ORDER BY {updated} DESC, t.thread_id ASC"
    ))?;
    let sessions = stmt
        .query_map([], |r| {
            let workspace_root: Option<String> = r.get(2)?;
            let payload_raw = text(r, 4)?;
            let worktree_cwd = serde_json::from_str::<serde_json::Value>(&payload_raw)
                .ok()
                .and_then(|v| {
                    v.get("worktreePath")
                        .and_then(serde_json::Value::as_str)
                        .filter(|s| !s.is_empty())
                        .map(PathBuf::from)
                });
            let workspace_path = workspace_root.filter(|s| !s.is_empty()).map(PathBuf::from);
            let cwd = worktree_cwd.or_else(|| workspace_path.clone());
            let repo_id = workspace_path
                .as_deref()
                .and_then(crate::infer_repo_id_from_cwd);
            Ok(DiscoveredSession {
                source: "t3".to_owned(),
                native_id: r.get(0)?,
                title: text(r, 1)?,
                cwd,
                repo_id,
                updated_at: text(r, 3)?,
            })
        })?
        .collect::<Result<_, _>>()?;
    Ok(sessions)
}

fn read_thread(conn: &Connection, thread_id: &str) -> Result<T3ThreadRow, AdapterError> {
    let columns = TableColumns::inspect(conn, THREADS)?;
    let fields = columns.projection(&[
        "project_id",
        "title",
        "default_provider",
        "runtime_mode",
        "interaction_mode",
        "active_provider_thread_id",
        "created_at",
        "updated_at",
        "archived_at",
        "deleted_at",
        "payload_json",
        "parent_thread_id",
    ]);
    conn.query_row(
        &format!("SELECT thread_id, {fields} FROM {THREADS} WHERE thread_id = ?1"),
        [thread_id],
        |r| {
            Ok(T3ThreadRow {
                thread_id: r.get(0)?,
                project_id: text(r, 1)?,
                title: text(r, 2)?,
                default_provider: text(r, 3)?,
                runtime_mode: text(r, 4)?,
                interaction_mode: text(r, 5)?,
                active_provider_thread_id: r.get(6)?,
                created_at: text(r, 7)?,
                updated_at: text(r, 8)?,
                archived_at: r.get(9)?,
                deleted_at: r.get(10)?,
                payload_json: text(r, 11)?,
                parent_thread_id: r.get(12)?,
            })
        },
    )
    .optional()?
    .ok_or_else(|| AdapterError::NotFound(format!("T3 thread not found: {thread_id}")))
}

fn read_project(conn: &Connection, project_id: &str) -> Result<Option<T3ProjectRow>, AdapterError> {
    let columns = TableColumns::inspect(conn, PROJECTS)?;
    if project_id.is_empty() || !columns.has("project_id") {
        return Ok(None);
    }
    let fields = columns.projection(&["title", "workspace_root"]);
    let project = conn
        .query_row(
            &format!("SELECT project_id, {fields} FROM {PROJECTS} WHERE project_id = ?1"),
            [project_id],
            |r| {
                Ok(T3ProjectRow {
                    project_id: r.get(0)?,
                    title: text(r, 1)?,
                    workspace_root: text(r, 2)?,
                })
            },
        )
        .optional()?;
    Ok(project)
}

fn thread_rows<T>(
    conn: &Connection,
    thread_id: &str,
    table: &'static str,
    key: &'static str,
    fields: &[&'static str],
    order: &'static str,
    read: fn(&Row<'_>) -> rusqlite::Result<T>,
) -> Result<Vec<T>, AdapterError> {
    let columns = TableColumns::inspect(conn, table)?;
    if columns.is_empty() {
        return Ok(Vec::new());
    }
    let fields = columns.projection(fields);
    let order = columns.optional(order);
    let mut stmt = conn.prepare(&format!(
        "SELECT {key}, {fields} FROM {table} WHERE thread_id = ?1 ORDER BY {order} ASC, {key} ASC"
    ))?;
    let rows = stmt
        .query_map([thread_id], read)?
        .collect::<Result<_, _>>()?;
    Ok(rows)
}

pub(super) fn load(conn: &Connection, thread_id: &str) -> Result<LoadedT3, AdapterError> {
    let thread = read_thread(conn, thread_id)?;
    let project = read_project(conn, &thread.project_id)?;
    let provider_threads = thread_rows(
        conn,
        thread_id,
        PROVIDERS,
        "provider_thread_id",
        &["provider", "status", "payload_json"],
        "first_run_ordinal",
        |r| {
            Ok(T3ProviderThreadRow {
                provider_thread_id: r.get(0)?,
                provider: text(r, 1)?,
                status: text(r, 2)?,
                payload_json: text(r, 3)?,
            })
        },
    )?;
    let runs = thread_rows(
        conn,
        thread_id,
        RUNS,
        "run_id",
        &[
            "ordinal",
            "provider",
            "provider_thread_id",
            "status",
            "requested_at",
            "completed_at",
            "payload_json",
        ],
        "ordinal",
        |r| {
            Ok(T3RunRow {
                run_id: r.get(0)?,
                ordinal: r.get::<_, Option<i64>>(1)?.unwrap_or_default(),
                provider: text(r, 2)?,
                provider_thread_id: r.get(3)?,
                status: text(r, 4)?,
                requested_at: text(r, 5)?,
                completed_at: r.get(6)?,
                payload_json: text(r, 7)?,
            })
        },
    )?;
    let messages = thread_rows(
        conn,
        thread_id,
        MESSAGES,
        "message_id",
        &["run_id", "role", "created_at", "updated_at", "payload_json"],
        "created_at",
        |r| {
            Ok(T3MessageRow {
                message_id: r.get(0)?,
                run_id: r.get(1)?,
                role: text(r, 2)?,
                created_at: text(r, 3)?,
                updated_at: text(r, 4)?,
                payload_json: r.get(5)?,
            })
        },
    )?;
    let turn_items = thread_rows(
        conn,
        thread_id,
        ITEMS,
        "turn_item_id",
        &[
            "run_id",
            "parent_item_id",
            "ordinal",
            "type",
            "payload_json",
        ],
        "ordinal",
        |r| {
            Ok(T3TurnItemRow {
                turn_item_id: r.get(0)?,
                run_id: r.get(1)?,
                parent_item_id: r.get(2)?,
                ordinal: r.get::<_, Option<i64>>(3)?.unwrap_or_default(),
                r#type: r.get(4)?,
                payload_json: r.get(5)?,
            })
        },
    )?;
    Ok(LoadedT3 {
        thread,
        project,
        provider_threads,
        runs,
        messages,
        turn_items,
    })
}
