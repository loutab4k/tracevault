mod rollout;

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use regex::Regex;
use rusqlite::OptionalExtension;
use tv_spec::{Actor, SafeFilename};
use url::Url;

use crate::hash::{epoch_secs_to_iso, sha256_digest, truncate_chars};
use crate::sqlite_snapshot::{
    DEFAULT_BACKUP_MAX_BYTES, TableColumns, with_readonly_sqlite_snapshot,
};
use crate::{
    AdapterError, DiscoveredSession, RawArtifactPayload, SourceAdapter, SourceSession,
    outcome_from_events,
};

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

    fn state_database(&self) -> Result<PathBuf, AdapterError> {
        let source_error =
            |e| AdapterError::SourceIo(format!("probe Codex state database failed: {e}"));
        let mut latest = None;
        for entry in fs::read_dir(&self.codex_dir).map_err(source_error)? {
            let entry = entry.map_err(source_error)?;
            let name = entry.file_name();
            let Some(number) = name
                .to_str()
                .and_then(|name| name.strip_prefix("state_"))
                .and_then(|name| name.strip_suffix(".sqlite"))
                .filter(|s| s.bytes().all(|b| b.is_ascii_digit()))
                .and_then(|s| s.parse::<u64>().ok())
            else {
                continue;
            };
            if entry.file_type().map_err(source_error)?.is_file() {
                latest = latest.max(Some((number, entry.path())));
            }
        }
        if let Some((_, path)) = latest {
            return Ok(path);
        }
        let fallback = self.codex_dir.join("state_5.sqlite");
        if fallback.symlink_metadata().is_ok_and(|m| !m.is_file()) {
            return Err(AdapterError::SourceIo(
                "Codex state database is not a regular file".to_owned(),
            ));
        }
        Ok(fallback)
    }

    pub fn list_summaries(&self) -> Result<Vec<CodexThreadSummary>, AdapterError> {
        let state_db = self.state_database()?;
        with_readonly_sqlite_snapshot(&state_db, self.backup_max_bytes, |conn| {
            let columns = TableColumns::inspect(conn, "threads")?;
            let fields = columns.projection(&[
                "cwd",
                "title",
                "git_origin_url",
                "created_at",
                "updated_at",
                "first_user_message",
            ]);
            let mut stmt = conn.prepare(&format!(
                "SELECT id, rollout_path, {fields} FROM threads ORDER BY id ASC"
            ))?;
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
                })?
                .collect::<Result<Vec<_>, _>>()?;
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
}

fn strip_git_suffix(path: &str) -> &str {
    let bytes = path.as_bytes();
    if bytes.len() >= 4 && bytes[bytes.len() - 4..].eq_ignore_ascii_case(b".git") {
        &path[..path.len() - 4]
    } else {
        path
    }
}

fn patterns() -> Option<&'static CodexPatterns> {
    static PATS: OnceLock<Option<CodexPatterns>> = OnceLock::new();
    PATS.get_or_init(|| {
        Some(CodexPatterns {
            url_userinfo: Regex::new(r"(?i)^([a-z][a-z0-9+.-]*://)[^/\s]*@").ok()?,
            scp_auth: Regex::new(
                r"(?i)^[^\s]+@([A-Za-z0-9.-]+):/?([^/\s@?#][^@\s?#]*?)(?:\.git)?/?$",
            )
            .ok()?,
            scp_plain: Regex::new(r"(?i)^([A-Za-z0-9.-]+):/?([^/\s@?#][^@\s?#]*?)(?:\.git)?/?$")
                .ok()?,
        })
    })
    .as_ref()
}

#[must_use]
pub fn has_unsafe_repo_path(path: &str) -> bool {
    path.contains(['\\', '%'])
        || path.contains("//")
        || path.split('/').any(|s| s == "." || s == "..")
}

fn parse_url_repo_id(raw: &str, url_userinfo: &Regex) -> Option<String> {
    if raw.chars().any(|c| c.is_control() || c.is_whitespace()) || raw.contains('\\') {
        return None;
    }
    let stripped = url_userinfo.replace(raw, "$1");
    if stripped.contains('@') {
        return None;
    }
    let (_, after_scheme) = stripped.split_once("://")?;
    if let Some((_, raw_path)) = after_scheme.split_once('/') {
        let path_only = raw_path.split(['?', '#']).next().unwrap_or(raw_path);
        if has_unsafe_repo_path(path_only) {
            return None;
        }
    }
    let parsed = Url::parse(&stripped).ok()?;
    if !matches!(
        parsed.scheme(),
        "https" | "http" | "ssh" | "git" | "git+ssh"
    ) {
        return None;
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return None;
    }
    let host = parsed.host_str()?;
    let trimmed = parsed.path().trim_matches('/');
    let clean_path = strip_git_suffix(trimmed);
    if has_unsafe_repo_path(clean_path) {
        return None;
    }
    if clean_path.is_empty() {
        Some(host.to_owned())
    } else {
        Some(format!("{host}/{clean_path}"))
    }
}

#[must_use]
pub fn normalize_repo_id(origin_url: Option<&str>) -> Option<String> {
    let raw = origin_url?.trim();
    if raw.is_empty()
        || raw.chars().any(|c| c.is_control() || c.is_whitespace())
        || raw.contains('\\')
    {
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
        if has_unsafe_repo_path(repo_path) {
            return None;
        }
        return (!repo_path.is_empty()).then(|| format!("{host}/{repo_path}"));
    }
    if let Some(caps) = pats.scp_plain.captures(raw) {
        let host = caps.get(1)?.as_str();
        let repo_path = caps.get(2)?.as_str().trim_matches('/');
        if has_unsafe_repo_path(repo_path) {
            return None;
        }
        if !repo_path.is_empty() {
            return Some(format!("{host}/{repo_path}"));
        }
    }
    None
}

fn resolve_rollout_path(rollout_path: &str, codex_dir: &Path) -> Result<PathBuf, AdapterError> {
    let raw_rollout = Path::new(rollout_path);
    let allowed_local = tv_spec::is_allowed_local_disk_path(raw_rollout);
    let has_rel_prefix = !raw_rollout.is_absolute()
        && raw_rollout
            .components()
            .any(|c| matches!(c, std::path::Component::Prefix(_)));
    let bad_verbatim = rollout_path
        .strip_prefix(r"\\?\")
        .is_some_and(|rest| rest.contains('/') || rest.split('\\').any(|s| s == "." || s == ".."));
    if rollout_path.is_empty()
        || has_rel_prefix
        || (raw_rollout.is_absolute() && !allowed_local)
        || (!allowed_local && (rollout_path.starts_with(r"\\") || rollout_path.starts_with("//")))
        || bad_verbatim
    {
        return Err(AdapterError::SourceIo(
            "refusing non-local Codex rollout path".to_owned(),
        ));
    }
    let canonical_codex = tv_spec::strip_verbatim_disk(
        fs::canonicalize(codex_dir)
            .map_err(|e| AdapterError::SourceIo(format!("canonicalize codex_dir failed: {e}")))?,
    );
    if !tv_spec::is_allowed_local_disk_path(&canonical_codex) {
        return Err(AdapterError::SourceIo(
            "refusing non-local codex_dir path".to_owned(),
        ));
    }
    let foreign_root_only = tv_spec::has_relative_prefix_or_root(raw_rollout);
    let (orig, name) = if foreign_root_only {
        let leaf = rollout_path
            .rsplit(['/', '\\'])
            .next()
            .filter(|s| !s.is_empty() && *s != "." && *s != "..")
            .ok_or_else(|| AdapterError::MalformedRecord("empty rollout filename".to_owned()))?;
        (None, std::ffi::OsString::from(leaf))
    } else {
        let path = if raw_rollout.is_absolute() {
            tv_spec::strip_verbatim_disk(raw_rollout.to_path_buf())
        } else {
            tv_spec::join_rel_components(&canonical_codex, rollout_path)
        };
        let leaf = path
            .file_name()
            .ok_or_else(|| AdapterError::MalformedRecord("empty rollout filename".to_owned()))?
            .to_os_string();
        (Some(path), leaf)
    };
    let mut name_zst = name.clone();
    name_zst.push(".zst");
    let archived = canonical_codex.join("archived_sessions");

    let mut candidates = Vec::with_capacity(4);
    if let Some(orig) = orig {
        let mut orig_zst = orig.as_os_str().to_os_string();
        orig_zst.push(".zst");
        candidates.push(orig);
        candidates.push(PathBuf::from(orig_zst));
    }
    candidates.push(archived.join(&name));
    candidates.push(archived.join(name_zst));
    for cand in candidates {
        if !tv_spec::is_allowed_local_disk_path(&cand) {
            continue;
        }
        if cand.is_file() {
            let resolved = tv_spec::strip_verbatim_disk(fs::canonicalize(&cand).map_err(|e| {
                AdapterError::SourceIo(format!("canonicalize rollout failed: {e}"))
            })?);
            if resolved.starts_with(&canonical_codex) {
                return Ok(resolved);
            }
        }
    }
    Err(AdapterError::NotFound(format!(
        "Codex rollout file not found inside codex_dir for {rollout_path}"
    )))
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
                repo_id: normalize_repo_id(s.git_origin_url.as_deref()),
                updated_at: epoch_secs_to_iso(Some(s.updated_at)),
            })
            .collect())
    }

    fn load_session(&self, native_id: &str) -> Result<SourceSession, AdapterError> {
        let state_db = self.state_database()?;
        let row = with_readonly_sqlite_snapshot(&state_db, self.backup_max_bytes, |conn| {
            let columns = TableColumns::inspect(conn, "threads")?;
            let fields = columns.projection(&[
                "cwd",
                "title",
                "git_branch",
                "git_sha",
                "git_origin_url",
                "model",
                "created_at",
                "updated_at",
                "first_user_message",
            ]);
            conn.query_row(
                &format!("SELECT id, rollout_path, {fields} FROM threads WHERE id = ?1"),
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
            .optional()?
            .ok_or_else(|| AdapterError::NotFound(format!("Codex thread not found: {native_id}")))
        })?;

        let rp = resolve_rollout_path(&row.rollout_path, &self.codex_dir)?;
        let rollout::Rollout {
            raw_bytes,
            events,
            cwd,
        } = rollout::load(&rp)?;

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

        let resolved_cwd = (!row.cwd.is_empty())
            .then(|| PathBuf::from(row.cwd))
            .or(cwd);
        let repo_id = normalize_repo_id(row.git_origin_url.as_deref()).or_else(|| {
            resolved_cwd
                .as_deref()
                .and_then(crate::infer_repo_id_from_cwd)
        });

        Ok(SourceSession {
            source: "codex".to_owned(),
            native_id: row.id.clone(),
            title: truncate_chars(&row.title, 200),
            cwd: resolved_cwd,
            repo_id,
            branch: row.git_branch.filter(|b| !b.is_empty()),
            base_commit: row.git_sha.filter(|s| !s.is_empty()),
            final_commit: None,
            created_at: epoch_secs_to_iso(row.created_at),
            updated_at: epoch_secs_to_iso(row.updated_at),
            models,
            linked_native_ids: vec![("codex".to_owned(), row.id.clone())],
            parent_session_id: None,
            first_user_text,
            outcome: outcome_from_events(&events),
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
