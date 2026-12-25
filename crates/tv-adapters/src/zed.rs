mod events;

use std::io::Read;
use std::path::{Path, PathBuf};

use bytes::Bytes;
use rusqlite::{Connection, Row};
use serde::Serialize;
use serde_json::{Value, json};
use tv_spec::{Actor, SafeFilename};

use crate::hash::{safe_id_part, sha256_digest, sort_json_keys, truncate_chars};
use crate::sqlite_snapshot::{
    DEFAULT_BACKUP_MAX_BYTES, TableColumns, with_readonly_sqlite_snapshot,
};
use crate::{
    AdapterError, DEFAULT_MAX_DECOMPRESSED_BYTES, DiscoveredSession, RawArtifactPayload,
    SourceAdapter, SourceSession, outcome_from_events,
};

#[derive(Debug, Clone)]
pub struct ZedAdapter {
    db_path: PathBuf,
}

impl ZedAdapter {
    #[must_use]
    pub fn new(db_path: PathBuf) -> Self {
        Self { db_path }
    }

    #[must_use]
    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    fn export(&self, row: &ThreadRow, thread: Value) -> Result<RawArtifactPayload, AdapterError> {
        let mut export = json!({"schema": "zed_export_v0.1", "metadata": row});
        export["thread"] = thread;
        let mut bytes = serde_json::to_vec_pretty(&sort_json_keys(export))
            .map_err(|_| malformed("cannot encode thread export"))?;
        bytes.push(b'\n');
        let raw_bytes = Bytes::from(bytes);
        let id = &row.metadata.id;
        Ok(RawArtifactPayload {
            artifact_id: format!("zed:{id}"),
            source: self.source_name().to_owned(),
            storage_kind: "sqlite_export".to_owned(),
            source_path: self.db_path.clone(),
            raw_filename: SafeFilename::parse(format!("zed_{}.json", safe_id_part(id)))?,
            raw_sha256: sha256_digest(&raw_bytes)?,
            raw_bytes,
        })
    }
}

fn malformed(reason: &str) -> AdapterError {
    AdapterError::MalformedRecord(format!("Zed: {reason}"))
}

fn nonempty(value: &str) -> Option<&str> {
    (!value.trim().is_empty()).then_some(value)
}

#[derive(Serialize)]
struct Metadata {
    id: String,
    summary: String,
    updated_at: String,
    folder_paths: Option<String>,
    folder_paths_order: Option<String>,
    created_at: Option<String>,
}

impl Metadata {
    fn projection(columns: &TableColumns) -> String {
        let optional = columns.projection(&["folder_paths", "folder_paths_order", "created_at"]);
        format!("id, summary, updated_at, {optional}")
    }

    fn read(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            id: row.get(0)?,
            summary: row.get(1)?,
            updated_at: row.get(2)?,
            folder_paths: row.get(3)?,
            folder_paths_order: row.get(4)?,
            created_at: row.get(5)?,
        })
    }

    fn title(&self, thread: Option<&Value>) -> String {
        let title = nonempty(&self.summary).or_else(|| {
            let thread = thread?;
            ["title", "summary"]
                .into_iter()
                .find_map(|field| thread.get(field)?.as_str().and_then(nonempty))
        });
        truncate_chars(title.unwrap_or(&self.id), 200)
    }

    fn cwd(&self) -> Option<PathBuf> {
        let paths = self.folder_paths.as_deref()?.split('\n').map(Path::new);
        if let Some(order) = &self.folder_paths_order
            && paths.clone().is_sorted()
            && let Some(path) = first_in_display_order(paths.clone(), order)
        {
            return Some(path.to_owned());
        }
        paths
            .filter(|path| !path.as_os_str().is_empty())
            .min()
            .map(Path::to_owned)
    }
}

fn first_in_display_order<'a>(
    paths: impl Iterator<Item = &'a Path>,
    order: &str,
) -> Option<&'a Path> {
    let mut positions = order.split(',');
    let mut first = None;
    for path in paths {
        let index = positions.next()?.parse::<usize>().ok()?;
        if !path.as_os_str().is_empty() && first.is_none_or(|(best, _)| index < best) {
            first = Some((index, path));
        }
    }
    if positions.next().is_some() {
        return None;
    }
    first.map(|(_, path)| path)
}

#[derive(Serialize)]
struct ThreadRow {
    #[serde(flatten)]
    metadata: Metadata,
    parent_id: Option<String>,
    data_type: String,
}

fn columns(conn: &Connection) -> Result<TableColumns, AdapterError> {
    let columns = TableColumns::inspect(conn, "threads")?;
    for column in ["id", "summary", "updated_at", "data_type", "data"] {
        if !columns.has(column) {
            return Err(AdapterError::SourceIo(format!(
                "missing Zed threads.{column}"
            )));
        }
    }
    Ok(columns)
}

const MAX_ZSTD_BLOB_BYTES: u64 = DEFAULT_MAX_DECOMPRESSED_BYTES + 1024 * 1024;

fn query_thread(conn: &Connection, id: &str) -> Result<(ThreadRow, Value), AdapterError> {
    let columns = columns(conn)?;
    let fields = Metadata::projection(&columns);
    let parent = columns.optional("parent_id");
    let mut statement = conn.prepare(&format!(
        "SELECT {fields}, {parent}, data_type,
                CASE WHEN (data_type = 'zstd' AND octet_length(data) > {MAX_ZSTD_BLOB_BYTES})
                       OR (data_type = 'json' AND octet_length(data) > {DEFAULT_MAX_DECOMPRESSED_BYTES})
                     THEN 1 ELSE 0 END,
                CASE WHEN (data_type = 'zstd' AND octet_length(data) <= {MAX_ZSTD_BLOB_BYTES})
                       OR (data_type = 'json' AND octet_length(data) <= {DEFAULT_MAX_DECOMPRESSED_BYTES})
                     THEN data END
         FROM threads WHERE id = ?1"
    ))?;
    let mut rows = statement.query([id])?;
    let row = rows
        .next()?
        .ok_or_else(|| AdapterError::NotFound(id.to_owned()))?;
    let thread = ThreadRow {
        metadata: Metadata::read(row)?,
        parent_id: row.get(6)?,
        data_type: row.get(7)?,
    };
    let oversized: bool = row.get(8)?;
    let bytes = row
        .get_ref(9)?
        .as_bytes_or_null()
        .map_err(|_| malformed("invalid thread blob"))?;
    let data = decode(&thread.data_type, bytes, oversized)?;
    Ok((thread, data))
}

fn too_large() -> AdapterError {
    malformed("thread exceeds the 128 MiB limit")
}

fn decompress(data: &[u8]) -> Result<Vec<u8>, AdapterError> {
    let invalid = |_| malformed("invalid zstd stream");
    let mut decoder = zstd::stream::read::Decoder::new(data).map_err(invalid)?;
    decoder
        .window_log_max(DEFAULT_MAX_DECOMPRESSED_BYTES.ilog2())
        .map_err(invalid)?;
    let mut buffer = Vec::new();
    decoder
        .take(DEFAULT_MAX_DECOMPRESSED_BYTES + 1)
        .read_to_end(&mut buffer)
        .map_err(invalid)?;
    if buffer.len() as u64 > DEFAULT_MAX_DECOMPRESSED_BYTES {
        return Err(too_large());
    }
    Ok(buffer)
}

fn decode(kind: &str, data: Option<&[u8]>, oversized: bool) -> Result<Value, AdapterError> {
    if oversized {
        return Err(too_large());
    }
    let buffer;
    let bytes = match kind {
        "json" => {
            let data = data.ok_or_else(|| malformed("missing thread blob"))?;
            if data.len() as u64 > DEFAULT_MAX_DECOMPRESSED_BYTES {
                return Err(too_large());
            }
            data
        }
        "zstd" => {
            let data = data.ok_or_else(|| malformed("missing thread blob"))?;
            if data.len() as u64 > MAX_ZSTD_BLOB_BYTES {
                return Err(too_large());
            }
            buffer = decompress(data)?;
            &buffer
        }
        _ => return Err(malformed("unsupported data_type")),
    };
    serde_json::from_slice(bytes).map_err(|e| {
        malformed(&format!(
            "invalid thread JSON at line {}, column {}",
            e.line(),
            e.column()
        ))
    })
}

fn model_name(thread: &Value) -> Option<String> {
    let model = thread.get("model")?;
    let name = nonempty(model.get("model")?.as_str()?)?;
    Some(
        match model
            .get("provider")
            .and_then(Value::as_str)
            .and_then(nonempty)
        {
            Some(provider) => format!("{provider}/{name}"),
            None => name.to_owned(),
        },
    )
}

impl SourceAdapter for ZedAdapter {
    fn source_name(&self) -> &'static str {
        "zed"
    }

    fn discover(&self) -> Result<Vec<DiscoveredSession>, AdapterError> {
        with_readonly_sqlite_snapshot(&self.db_path, DEFAULT_BACKUP_MAX_BYTES, |conn| {
            let fields = Metadata::projection(&columns(conn)?);
            let mut statement = conn.prepare(&format!(
                "SELECT {fields} FROM threads ORDER BY updated_at DESC, id ASC"
            ))?;
            let rows = statement.query_map([], |row| {
                let metadata = Metadata::read(row)?;
                Ok(DiscoveredSession {
                    source: self.source_name().to_owned(),
                    title: metadata.title(None),
                    cwd: metadata.cwd(),
                    repo_id: None,
                    native_id: metadata.id,
                    updated_at: metadata.updated_at,
                })
            })?;
            Ok(rows.collect::<Result<_, _>>()?)
        })
    }

    fn load_session(&self, native_id: &str) -> Result<SourceSession, AdapterError> {
        let (row, thread) =
            with_readonly_sqlite_snapshot(&self.db_path, DEFAULT_BACKUP_MAX_BYTES, |conn| {
                query_thread(conn, native_id)
            })?;
        let events = events::parse(&thread, &row.metadata.updated_at)?;
        let first_user_text = events
            .iter()
            .find(|event| event.actor == Actor::User && !event.raw_content.is_empty())
            .map_or_else(String::new, |event| event.raw_content.clone());
        let parent = row.parent_id.as_deref().and_then(nonempty).or_else(|| {
            thread
                .pointer("/subagent_context/parent_thread_id")?
                .as_str()
                .and_then(nonempty)
        });
        let metadata = &row.metadata;
        let cwd = metadata.cwd();
        let repo_id = cwd.as_deref().and_then(crate::infer_repo_id_from_cwd);
        let parent_session_id = parent.map(|id| format!("{}:{id}", self.source_name()));
        Ok(SourceSession {
            source: self.source_name().to_owned(),
            native_id: metadata.id.clone(),
            title: metadata.title(Some(&thread)),
            cwd,
            repo_id,
            branch: None,
            base_commit: None,
            final_commit: None,
            created_at: metadata
                .created_at
                .as_deref()
                .and_then(nonempty)
                .unwrap_or(&metadata.updated_at)
                .to_owned(),
            updated_at: metadata.updated_at.clone(),
            models: model_name(&thread).into_iter().collect(),
            linked_native_ids: parent
                .map(|id| (self.source_name().to_owned(), id.to_owned()))
                .into_iter()
                .collect(),
            parent_session_id,
            first_user_text,
            outcome: outcome_from_events(&events),
            raw_artifact: self.export(&row, thread)?,
            events,
        })
    }
}
