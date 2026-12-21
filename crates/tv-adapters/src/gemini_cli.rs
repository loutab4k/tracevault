mod events;
mod files;
mod replay;

use std::cmp::Reverse;
use std::collections::BTreeMap;
use std::path::PathBuf;

use bytes::Bytes;
use serde_json::Value;
use tv_spec::SafeFilename;

use self::replay::Conversation;
use crate::hash::{safe_id_part, sha256_digest, truncate_chars};
use crate::{
    AdapterError, DiscoveredSession, RawArtifactPayload, SourceAdapter, SourceSession,
    outcome_from_events,
};

const SOURCE: &str = "gemini-cli";

fn non_blank(value: &Value) -> Option<&str> {
    value.as_str().filter(|s| !s.trim().is_empty())
}

fn valid_id(id: &str) -> bool {
    !id.trim().is_empty() && SafeFilename::parse(id).is_ok()
}

struct Recording {
    summary: DiscoveredSession,
    first_user_text: String,
    record: Conversation,
    path: PathBuf,
    raw_bytes: Bytes,
}

impl Recording {
    fn new(record: Conversation, path: PathBuf, raw_bytes: Bytes, native_id: String) -> Self {
        let first_user_text = record
            .messages()
            .filter(|m| m.get("type").and_then(Value::as_str) == Some("user"))
            .find_map(events::message_text)
            .unwrap_or_default();
        let title = match record.field("summary") {
            Some(summary) => summary.to_owned(),
            None if first_user_text.is_empty() => native_id.clone(),
            None => truncate_chars(first_user_text.trim(), 160),
        };
        let cwd = record
            .metadata
            .get("directories")
            .and_then(Value::as_array)
            .and_then(|dirs| dirs.iter().find_map(non_blank))
            .map(PathBuf::from);
        let updated_at = record
            .field("lastUpdated")
            .or_else(|| {
                record
                    .messages()
                    .rev()
                    .find_map(|m| non_blank(m.get("timestamp")?))
            })
            .or_else(|| record.field("startTime"))
            .unwrap_or_default()
            .to_owned();
        let summary = DiscoveredSession {
            source: SOURCE.to_owned(),
            native_id,
            title,
            cwd,
            repo_id: None,
            updated_at,
        };
        Self {
            summary,
            first_user_text,
            record,
            path,
            raw_bytes,
        }
    }

    fn into_session(self) -> Result<SourceSession, AdapterError> {
        let Self {
            summary,
            first_user_text,
            record,
            path,
            raw_bytes,
        } = self;
        let (events, models) = events::collect(&record);
        let created_at = record
            .field("startTime")
            .or_else(|| {
                record
                    .messages()
                    .find_map(|m| non_blank(m.get("timestamp")?))
            })
            .unwrap_or_default()
            .to_owned();
        let subagent = record.metadata.get("subagentMetadata");
        let parent_raw = subagent.and_then(|m| non_blank(m.get("parentSessionId")?));
        let parent_session_id = parent_raw.map(|parent| format!("{SOURCE}:{parent}"));
        let linked_native_ids = parent_raw
            .map(|parent| (SOURCE.to_owned(), parent.to_owned()))
            .into_iter()
            .collect();
        let outcome = if subagent.and_then(|m| non_blank(m.get("error")?)).is_some() {
            "failed".to_owned()
        } else {
            outcome_from_events(&events)
        };
        let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("jsonl");
        let raw_artifact = RawArtifactPayload {
            artifact_id: format!("{SOURCE}:{}", summary.native_id),
            source: SOURCE.to_owned(),
            storage_kind: "file".to_owned(),
            raw_filename: SafeFilename::parse(format!(
                "gemini_cli_{}.{ext}",
                safe_id_part(&summary.native_id)
            ))?,
            source_path: path,
            raw_sha256: sha256_digest(&raw_bytes)?,
            raw_bytes,
        };
        let repo_id = summary
            .cwd
            .as_deref()
            .and_then(crate::infer_repo_id_from_cwd);
        Ok(SourceSession {
            source: summary.source,
            native_id: summary.native_id,
            title: summary.title,
            cwd: summary.cwd,
            repo_id,
            branch: None,
            base_commit: None,
            final_commit: None,
            created_at,
            updated_at: summary.updated_at,
            models,
            linked_native_ids,
            parent_session_id,
            first_user_text,
            outcome,
            raw_artifact,
            events,
        })
    }
}

#[derive(Debug, Clone)]
pub struct GeminiCliAdapter {
    root_dir: PathBuf,
}

impl GeminiCliAdapter {
    #[must_use]
    pub fn new(root_dir: PathBuf) -> Self {
        Self { root_dir }
    }

    fn scan<T>(
        &self,
        requested: Option<&str>,
        select: impl Fn(Recording) -> T,
    ) -> Result<Vec<T>, AdapterError> {
        let mut selected = BTreeMap::new();
        let mut oversized = false;
        files::visit(&self.root_dir, requested, |path, data| {
            let files::Transcript::Complete(raw_bytes) = data else {
                oversized = true;
                return;
            };
            let Some(record) = Conversation::parse(&raw_bytes) else {
                return;
            };
            let Some(id) = record.field("sessionId") else {
                return;
            };
            if requested.is_some_and(|wanted| wanted != id) || !valid_id(id) {
                return;
            }
            let id = id.to_owned();
            let recording = Recording::new(record, path, raw_bytes, id.clone());
            let rank = (
                recording.path.extension().is_some_and(|ext| ext == "jsonl"),
                recording.summary.updated_at.clone(),
                Reverse(recording.path.clone()),
            );
            if selected.get(&id).is_none_or(|(current, _)| rank > *current) {
                selected.insert(id, (rank, select(recording)));
            }
        })?;
        if oversized && selected.is_empty() {
            return Err(AdapterError::MalformedRecord(
                "Gemini CLI session exceeds 128 MiB".to_owned(),
            ));
        }
        Ok(selected.into_values().map(|(_, item)| item).collect())
    }
}

impl SourceAdapter for GeminiCliAdapter {
    fn source_name(&self) -> &'static str {
        SOURCE
    }

    fn discover(&self) -> Result<Vec<DiscoveredSession>, AdapterError> {
        let mut sessions = self.scan(None, |recording| recording.summary)?;
        sessions.sort_by(|a, b| {
            b.updated_at
                .cmp(&a.updated_at)
                .then_with(|| a.native_id.cmp(&b.native_id))
        });
        Ok(sessions)
    }

    fn load_session(&self, native_id: &str) -> Result<SourceSession, AdapterError> {
        let not_found = || AdapterError::NotFound("Gemini CLI session".to_owned());
        if !valid_id(native_id) {
            return Err(not_found());
        }
        self.scan(Some(native_id), std::convert::identity)?
            .pop()
            .ok_or_else(not_found)?
            .into_session()
    }
}
