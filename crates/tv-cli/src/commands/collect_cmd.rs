use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use chrono::{SecondsFormat, Utc};
use clap::Args;
use serde_json::json;
use tv_adapters::hash::sha256_digest;
use tv_adapters::{
    AdapterError, ClaudeAdapter, CodexAdapter, GeminiCliAdapter, OpenCodeAdapter, PluginAdapter,
    PolicySessionTarget, SourceAdapter, StageOptions, T3Adapter, ZedAdapter,
    find_heuristic_codex_match, link_sessions, stage_case,
};
use tv_index::{
    DEFAULT_CACHE_MAX_BYTES, DistilledRevisionWrite, IndexReader, IndexWriter, SecureCache,
    SqliteIndex,
};
use tv_spec::{ArchivePolicy, LinkConfidence, RevisionNumber};

use super::{
    CliDataRights, CliSensitivity, CommandResult, SourcePaths, classification_label, failure,
    invalid_argument, staging,
};
use crate::paths::{VaultPaths, initialize, load_repo_policy, merge_repo_policies};
use tv_index::directory::{MissingDirectory, checked_directory};

#[cfg(test)]
mod tests;

/// One native session and any optional classification overrides.
#[derive(Debug, Args)]
pub struct CollectArgs {
    /// Collect a T3 thread and any linked Codex sessions.
    #[arg(long)]
    pub t3_thread: Option<String>,
    /// Collect a Codex thread by native ID.
    #[arg(long)]
    pub codex_thread: Option<String>,
    /// Collect a Claude Code session by native ID.
    #[arg(long)]
    pub claude_session: Option<String>,
    /// Collect a session from opencode.db by native ID.
    #[arg(long)]
    pub opencode_session: Option<String>,
    /// Collect a Gemini CLI session by native ID.
    #[arg(long)]
    pub gemini_session: Option<String>,
    /// Collect a Zed agent thread by native ID.
    #[arg(long)]
    pub zed_thread: Option<String>,
    /// Run this adapter executable for plugin collection.
    #[arg(long)]
    pub plugin_bin: Option<PathBuf>,
    /// Identify the plugin source in this archive.
    #[arg(long)]
    pub plugin_name: Option<String>,
    /// Load this native session through the selected plugin.
    #[arg(long)]
    pub plugin_session: Option<String>,
    #[command(flatten)]
    pub inputs: SourcePaths,
    /// Set a rights floor. Existing restrictions still apply.
    #[arg(long, value_enum)]
    pub data_rights: Option<CliDataRights>,
    /// Raise sensitivity without relaxing prior restrictions.
    #[arg(long, value_enum)]
    pub sensitivity: Option<CliSensitivity>,
    /// Try matching a Codex session when a T3 link is missing.
    #[arg(long)]
    pub heuristic_link: bool,
}

enum SelectedSource<'a> {
    T3(&'a str),
    Codex(&'a str),
    Claude(&'a str),
    OpenCode(&'a str),
    GeminiCli(&'a str),
    Zed(&'a str),
    Plugin {
        bin: &'a Path,
        name: &'a str,
        session: &'a str,
    },
}

fn select_source(args: &CollectArgs) -> Result<SelectedSource<'_>, (u8, String)> {
    const SOURCE_FLAGS: &str = "--t3-thread, --codex-thread, --claude-session, --opencode-session, \
                                --gemini-session, --zed-thread, or --plugin-*";
    let mut selected = None;
    for candidate in [
        args.t3_thread.as_deref().map(SelectedSource::T3),
        args.codex_thread.as_deref().map(SelectedSource::Codex),
        args.claude_session.as_deref().map(SelectedSource::Claude),
        args.opencode_session
            .as_deref()
            .map(SelectedSource::OpenCode),
        args.gemini_session
            .as_deref()
            .map(SelectedSource::GeminiCli),
        args.zed_thread.as_deref().map(SelectedSource::Zed),
    ]
    .into_iter()
    .flatten()
    {
        if selected.is_some() {
            return Err(invalid_argument(format!(
                "specify only one source flag at a time ({SOURCE_FLAGS})"
            )));
        }
        selected = Some(candidate);
    }
    let plugin_any =
        args.plugin_bin.is_some() || args.plugin_name.is_some() || args.plugin_session.is_some();
    if plugin_any {
        if selected.is_some() {
            return Err(invalid_argument(format!(
                "specify only one source flag at a time ({SOURCE_FLAGS})"
            )));
        }
        let (Some(bin), Some(name), Some(session)) = (
            args.plugin_bin.as_deref(),
            args.plugin_name.as_deref(),
            args.plugin_session.as_deref(),
        ) else {
            return Err(invalid_argument(
                "plugin collection requires --plugin-bin, --plugin-name, and --plugin-session",
            ));
        };
        if super::discover_cmd::reserved(name) {
            return Err(invalid_argument(
                "plugin name is reserved for a built-in adapter",
            ));
        }
        selected = Some(SelectedSource::Plugin { bin, name, session });
    }
    selected.ok_or_else(|| invalid_argument(format!("specify one source: {SOURCE_FLAGS}")))
}

fn resolve_linked_case(args: &CollectArgs) -> Result<tv_adapters::LinkedCase, (u8, String)> {
    let inputs = &args.inputs;
    let (source, id): (Box<dyn SourceAdapter>, &str) = match select_source(args)? {
        SelectedSource::T3(id) => (Box::new(T3Adapter::new(inputs.t3_db())), id),
        SelectedSource::Codex(id) => (Box::new(CodexAdapter::new(inputs.codex_dir())), id),
        SelectedSource::Claude(id) => (Box::new(ClaudeAdapter::new(inputs.claude_dir())), id),
        SelectedSource::OpenCode(id) => (Box::new(OpenCodeAdapter::new(inputs.opencode_db())), id),
        SelectedSource::GeminiCli(id) => (Box::new(GeminiCliAdapter::new(inputs.gemini_dir())), id),
        SelectedSource::Zed(id) => (Box::new(ZedAdapter::new(inputs.zed_db())), id),
        SelectedSource::Plugin { bin, name, session } => (
            Box::new(
                PluginAdapter::new(name, bin.to_path_buf())
                    .map_err(|_| invalid_argument("invalid adapter plugin name"))?,
            ),
            session,
        ),
    };
    load_linked_case(source.as_ref(), id, inputs, args.heuristic_link, false)
        .map_err(LoadCaseError::into_collect_command)
}

pub(super) enum LoadCaseError {
    ExcludedPath,
    Skippable(&'static str),
    Fatal(String),
}

impl LoadCaseError {
    pub(super) fn into_message(self) -> String {
        match self {
            Self::ExcludedPath => "collection refused by exclude_paths".to_owned(),
            Self::Skippable(reason) => reason.to_owned(),
            Self::Fatal(message) => message,
        }
    }

    pub(super) fn into_collect_command(self) -> (u8, String) {
        match self {
            Self::ExcludedPath => failure("collection refused by exclude_paths"),
            other => invalid_argument(other.into_message()),
        }
    }
}

pub(super) enum CollectError {
    ExcludedPath,
    Skippable(&'static str),
    Command(u8, String),
}

impl CollectError {
    pub(super) fn into_command(self) -> (u8, String) {
        match self {
            Self::ExcludedPath => failure("collection refused by exclude_paths"),
            Self::Skippable(reason) => failure(reason),
            Self::Command(code, message) => (code, message),
        }
    }
}

pub(super) fn load_linked_case(
    source: &dyn SourceAdapter,
    id: &str,
    inputs: &SourcePaths,
    heuristic_link: bool,
    skip_malformed_linked: bool,
) -> Result<tv_adapters::LinkedCase, LoadCaseError> {
    let session = source.load_session(id).map_err(|err| match err {
        AdapterError::MalformedRecord(_) => LoadCaseError::Skippable("malformed source record"),
        AdapterError::NotFound(_) => LoadCaseError::Skippable("session not found"),
        AdapterError::ExcludedPath(_) => LoadCaseError::ExcludedPath,
        other => LoadCaseError::Fatal(super::discover_cmd::adapter_error(other)),
    })?;
    if session.source != "t3" {
        return link_sessions(session, Vec::new(), LinkConfidence::Exact)
            .map_err(|e| LoadCaseError::Fatal(e.to_string()));
    }
    let codex = CodexAdapter::new(inputs.codex_dir());
    let mut linked_sessions = Vec::new();
    let mut confidence = LinkConfidence::Exact;
    for (src, cid) in &session.linked_native_ids {
        if src == "codex" {
            match codex.load_session(cid) {
                Ok(cs) => linked_sessions.push(cs),
                Err(AdapterError::NotFound(_)) => {}
                Err(AdapterError::MalformedRecord(_)) if skip_malformed_linked => {}
                Err(e) => {
                    return Err(LoadCaseError::Fatal(format!(
                        "failed to load linked codex session: {}",
                        super::discover_cmd::adapter_error(e)
                    )));
                }
            }
        }
    }
    if linked_sessions.is_empty()
        && heuristic_link
        && let Ok(summaries) = codex.list_summaries()
        && let Some(matched_id) = find_heuristic_codex_match(&session, &summaries)
        && let Ok(cs) = codex.load_session(&matched_id)
    {
        linked_sessions.push(cs);
        confidence = LinkConfidence::Heuristic;
    }
    link_sessions(session, linked_sessions, confidence)
        .map_err(|e| LoadCaseError::Fatal(e.to_string()))
}

fn load_effective_repo_policy(
    linked: &tv_adapters::LinkedCase,
) -> Result<Option<ArchivePolicy>, String> {
    let mut seen_cwds = BTreeSet::new();
    let mut found = Vec::new();
    for sess in &linked.sessions {
        if let Some(cwd) = sess.cwd.as_deref().filter(|p| !p.as_os_str().is_empty())
            && seen_cwds.insert(cwd.to_path_buf())
            && let Some(policy) = load_repo_policy(Some(cwd))?
        {
            found.push(policy);
        }
    }
    merge_repo_policies(&found)
}

pub(super) async fn cmd_collect(
    paths: &VaultPaths,
    args: &CollectArgs,
    as_json: bool,
) -> Result<String, (u8, String)> {
    paths.load_validated_policy().map_err(invalid_argument)?;
    let linked = resolve_linked_case(args)?;
    load_effective_repo_policy(&linked).map_err(invalid_argument)?;
    initialize(paths).await?;
    let index = SqliteIndex::open(&paths.index_db).map_err(failure)?;
    let (staged, effective) =
        collect_linked(paths, &index, &linked, args.data_rights, args.sensitivity)
            .map_err(CollectError::into_command)?;
    format_collect_output(&staged, effective, as_json)
}

pub(super) fn collect_linked(
    paths: &VaultPaths,
    index: &SqliteIndex,
    linked: &tv_adapters::LinkedCase,
    rights: Option<CliDataRights>,
    sensitivity: Option<CliSensitivity>,
) -> Result<(tv_adapters::StagedCase, tv_spec::Classification), CollectError> {
    let user_policy = match paths
        .load_validated_policy()
        .map_err(|e| CollectError::Command(2, e))?
    {
        Some((policy, rules)) => {
            let targets: Vec<PolicySessionTarget<'_>> = linked
                .sessions
                .iter()
                .map(|sess| {
                    PolicySessionTarget::new(
                        sess.repo_id.as_deref().filter(|s| !s.is_empty()),
                        sess.cwd.as_deref().filter(|p| !p.as_os_str().is_empty()),
                    )
                })
                .collect();
            Some(
                rules
                    .resolve_for_sessions(&policy, &targets)
                    .map_err(|e| CollectError::Command(2, e.to_string()))?,
            )
        }
        None => None,
    };
    let repo_policy =
        load_effective_repo_policy(linked).map_err(|e| CollectError::Command(2, e))?;
    let redactor = super::redactor(user_policy.as_ref(), repo_policy.as_ref())
        .map_err(|(code, msg)| CollectError::Command(code, msg))?;
    let existing = index
        .get_case(&linked.case_id)
        .map_err(|e| CollectError::Command(1, e.to_string()))?;
    let next_rev_u32 = existing
        .as_ref()
        .map_or(1, |c| c.latest_revision.get().saturating_add(1));
    let revision =
        RevisionNumber::new(next_rev_u32).map_err(|e| CollectError::Command(1, e.to_string()))?;

    let staged = stage_case(
        linked,
        &redactor,
        None,
        &StageOptions {
            staging_root: &paths.staging_dir,
            revision,
            repo_policy: repo_policy.as_ref(),
            user_policy: user_policy.as_ref(),
            cli_data_rights: rights.map(Into::into),
            cli_sensitivity: sensitivity.map(Into::into),
            existing_classification: existing.as_ref().map(|c| c.classification),
            existing_allow_export: existing.as_ref().map(|c| c.allow_export),
            home_rules_sha: None,
            dotfiles_sha: None,
            refuse_existing_stage_dir: true,
        },
    )
    .map_err(|e| match e {
        AdapterError::InvalidPolicy(msg) => CollectError::Command(2, msg),
        AdapterError::ExcludedPath(_) => CollectError::ExcludedPath,
        AdapterError::MalformedRecord(_) => CollectError::Skippable("malformed source record"),
        other => CollectError::Command(1, other.to_string()),
    })?;

    let effective = record_staged(index, linked, &staged)
        .map_err(|original| {
            if let Err((_, cleanup)) = staging::rollback(paths, index, &staged) {
                failure(format!(
                    "{}; staging rollback failed: {cleanup}",
                    original.1
                ))
            } else {
                original
            }
        })
        .map_err(|(code, msg)| CollectError::Command(code, msg))?;
    if effective.is_vault_only() {
        let cache = SecureCache::new(paths.cache_dir.clone(), DEFAULT_CACHE_MAX_BYTES)
            .map_err(|e| CollectError::Command(1, e.to_string()))?;
        cache
            .purge_case(&linked.case_id)
            .map_err(|e| CollectError::Command(1, e.to_string()))?;
    }
    Ok((staged, effective))
}

fn record_staged(
    index: &SqliteIndex,
    linked: &tv_adapters::LinkedCase,
    staged: &tv_adapters::StagedCase,
) -> CommandResult<tv_spec::Classification> {
    let dir = checked_directory(&staged.stage_dir, MissingDirectory::Reject).map_err(failure)?;
    let manifest_bytes = staging::read_file(
        &dir,
        &tv_spec::SafeRelPath::parse("manifest.json").map_err(failure)?,
    )?;
    let manifest_sha256 = sha256_digest(&manifest_bytes).map_err(|e| (1, e.to_string()))?;
    let excerpt = staged
        .events
        .iter()
        .take(12)
        .map(|e| e.content.chars().take(240).collect::<String>())
        .collect::<Vec<_>>()
        .join("\n");
    let now = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);
    let primary = linked
        .sessions
        .first()
        .ok_or_else(|| failure("linked case has no primary session"))?;
    let created_at = if primary.created_at.is_empty() {
        now.clone()
    } else {
        primary.created_at.clone()
    };
    let updated_at = if primary.updated_at.is_empty() {
        now
    } else {
        primary.updated_at.clone()
    };

    index
        .record_distilled_revision(&DistilledRevisionWrite {
            manifest: staged.manifest.clone(),
            manifest_sha256,
            card: staged.card.clone(),
            sanitized_excerpt: excerpt,
            created_at,
            updated_at,
        })
        .map_err(failure)
}

fn format_collect_output(
    staged: &tv_adapters::StagedCase,
    effective: tv_spec::Classification,
    as_json: bool,
) -> CommandResult {
    if as_json {
        let payload = json!({
            "case_id": staged.manifest.case_id().as_str(),
            "revision": staged.manifest.revision().get(),
            "stage_dir": staged.stage_dir.display().to_string(),
            "data_rights": effective.data_rights(),
            "sensitivity": effective.sensitivity(),
            "link_confidence": staged.manifest.link_confidence(),
            "artifacts": staged.manifest.artifacts().len(),
            "events": staged.events.len(),
            "blobs": staged.blobs.len(),
            "redaction_counts": staged.redaction_counts,
        });
        super::json_output(&payload)
    } else {
        Ok(format!(
            "Collected {} rev-{} ({}, {} artifacts, {} events, {} blobs)",
            staged.manifest.case_id().as_str(),
            staged.manifest.revision().get(),
            classification_label(effective),
            staged.manifest.artifacts().len(),
            staged.events.len(),
            staged.blobs.len(),
        ))
    }
}
