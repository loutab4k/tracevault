mod export_cmd;
mod improve_cmd;
mod replicate_cmd;
mod revision;

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use chrono::{SecondsFormat, Utc};
use clap::{Args, Parser, Subcommand, ValueEnum};
use serde_json::json;
use tv_adapters::hash::sha256_digest;
use tv_adapters::{
    AdapterError, ClaudeAdapter, CodexAdapter, OpenCodeAdapter, PluginAdapter, SourceAdapter,
    StageOptions, T3Adapter, find_heuristic_codex_match, link_sessions, stage_case,
};
use tv_gateway::{AgentReadGateway, Gateway, GatewayDeps, ReadCaseRequest, serve_mcp_stdio};
use tv_index::{
    DEFAULT_CACHE_MAX_BYTES, DistilledRevisionWrite, IndexReader, IndexWriter, SearchQuery,
    SecureCache, SqliteIndex,
};
use tv_redact::RedactionEngine;
use tv_spec::{
    ArchivePolicy, CaseId, DataRights, HexDigest64, LinkConfidence, ReadView, RevisionNumber,
    Sensitivity,
};
use tv_vault::{AgeSanitizedKeyRing, OpenDalVault, SanitizedVaultReader};

pub use self::export_cmd::{CliExportFormat, ExportArgs};
pub use self::improve_cmd::{ImproveArgs, ImproveCommand};
pub use self::replicate_cmd::ReplicateArgs;
use self::revision::{cmd_scrub, cmd_upload_and_verify};
use crate::doctor::run_doctor;
use crate::gc::evaluate_gc_dry_run;
use crate::paths::{
    VaultPaths, default_claude_dir, default_codex_dir, default_opencode_db, default_t3_db,
    ensure_vault_initialized, load_repo_policy,
};
use crate::tui::run_interactive_tui;

#[derive(Debug, Parser)]
#[command(
    name = "tracevault",
    version,
    about = "Encrypted split-key local archive, FTS5 search, TUI, and MCP gateway for AI coding trajectories"
)]
pub struct Cli {
    #[arg(long, global = true)]
    pub vault_home: Option<PathBuf>,

    #[arg(long, global = true)]
    pub vault_dir: Option<PathBuf>,

    #[arg(long, global = true)]
    pub json: bool,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CliDataRights {
    OwnOpen,
    OwnPrivate,
    ClientNda,
}

impl From<CliDataRights> for DataRights {
    fn from(v: CliDataRights) -> Self {
        match v {
            CliDataRights::OwnOpen => Self::OwnOpen,
            CliDataRights::OwnPrivate => Self::OwnPrivate,
            CliDataRights::ClientNda => Self::ClientNda,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CliSensitivity {
    Normal,
    Secret,
}

impl From<CliSensitivity> for Sensitivity {
    fn from(v: CliSensitivity) -> Self {
        match v {
            CliSensitivity::Normal => Self::Normal,
            CliSensitivity::Secret => Self::Secret,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CliView {
    Card,
    Outline,
    Events,
    Blob,
}

impl From<CliView> for ReadView {
    fn from(v: CliView) -> Self {
        match v {
            CliView::Card => Self::Card,
            CliView::Outline => Self::Outline,
            CliView::Events => Self::Events,
            CliView::Blob => Self::Blob,
        }
    }
}

#[derive(Debug, Subcommand)]
pub enum Command {
    Init,
    Status,
    #[command(alias = "ls")]
    List {
        #[arg(long, default_value_t = 30)]
        limit: u32,
    },
    Doctor,
    Collect(CollectArgs),
    UploadAndVerify {
        case_id: String,
        #[arg(long)]
        revision: Option<u32>,
    },
    Scrub {
        case_id: String,
        #[arg(long)]
        revision: Option<u32>,
    },
    Search(SearchArgs),
    Read(ReadArgs),
    #[command(about = "Export sanitized trajectories under an explicit rights policy")]
    Export(ExportArgs),
    #[command(about = "Analyze searchable failures and draft proposals for manual review")]
    Improve(ImproveArgs),
    #[command(about = "Copy a verified revision to a distinct vault and verify the ciphertext")]
    Replicate(ReplicateArgs),
    Gc {
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        execute: bool,
    },
    Mcp,
    Tui,
}

#[derive(Debug, Args)]
pub struct CollectArgs {
    #[arg(long)]
    pub t3_thread: Option<String>,
    #[arg(long)]
    pub codex_thread: Option<String>,
    #[arg(long)]
    pub claude_session: Option<String>,
    #[arg(long)]
    pub opencode_session: Option<String>,
    #[arg(long)]
    pub plugin_bin: Option<PathBuf>,
    #[arg(long)]
    pub plugin_name: Option<String>,
    #[arg(long)]
    pub plugin_session: Option<String>,
    #[arg(long)]
    pub t3_db: Option<PathBuf>,
    #[arg(long)]
    pub codex_dir: Option<PathBuf>,
    #[arg(long)]
    pub claude_dir: Option<PathBuf>,
    #[arg(long)]
    pub opencode_db: Option<PathBuf>,
    #[arg(long, value_enum)]
    pub data_rights: Option<CliDataRights>,
    #[arg(long, value_enum)]
    pub sensitivity: Option<CliSensitivity>,
    #[arg(long)]
    pub heuristic_link: bool,
}

#[derive(Debug, Args)]
pub struct SearchArgs {
    #[arg(default_value = "")]
    pub query: String,
    #[arg(long)]
    pub repo: Option<String>,
    #[arg(long)]
    pub outcome: Option<String>,
    #[arg(long)]
    pub error_tag: Option<String>,
    #[arg(long)]
    pub date_from: Option<String>,
    #[arg(long)]
    pub date_to: Option<String>,
    #[arg(long, default_value_t = 20)]
    pub limit: u32,
}

#[derive(Debug, Args)]
pub struct ReadArgs {
    pub case_id: String,
    #[arg(long)]
    pub revision: Option<u32>,
    #[arg(long, value_enum, default_value_t = CliView::Card)]
    pub view: CliView,
    #[arg(long, default_value_t = 0)]
    pub offset: u32,
    #[arg(long, default_value_t = 50)]
    pub limit: u32,
    #[arg(long)]
    pub blob_ref: Option<String>,
}

#[derive(Debug)]
pub struct CommandOutput {
    pub exit_code: u8,
    pub stdout: String,
    pub stderr: String,
}

impl CommandOutput {
    fn ok(stdout: String) -> Self {
        Self {
            exit_code: 0,
            stdout,
            stderr: String::new(),
        }
    }

    fn err(exit_code: u8, msg: impl Into<String>) -> Self {
        Self {
            exit_code,
            stdout: String::new(),
            stderr: msg.into(),
        }
    }
}

type CommandResult<T = String> = Result<T, (u8, String)>;

fn failure(error: impl std::fmt::Display) -> (u8, String) {
    (1, error.to_string())
}

fn invalid_argument(error: impl std::fmt::Display) -> (u8, String) {
    (2, error.to_string())
}

fn json_output(value: &impl serde::Serialize) -> CommandResult {
    serde_json::to_string_pretty(value).map_err(failure)
}

fn open_primary(paths: &VaultPaths) -> CommandResult<(OpenDalVault, AgeSanitizedKeyRing)> {
    let vault = OpenDalVault::fs_existing("primary", &paths.vault_dir).map_err(failure)?;
    let keys = AgeSanitizedKeyRing::load_file(&paths.sanitized_key).map_err(failure)?;
    Ok((vault, keys))
}

fn from_result(res: CommandResult) -> CommandOutput {
    match res {
        Ok(out) => CommandOutput::ok(out),
        Err((code, msg)) => CommandOutput::err(code, msg),
    }
}

fn open_sanitized_gateway(
    paths: &VaultPaths,
) -> Result<AgentReadGateway<SqliteIndex, OpenDalVault, AgeSanitizedKeyRing>, String> {
    let index = SqliteIndex::open_readonly(&paths.index_db).map_err(|e| e.to_string())?;
    let (vault, key_ring) = open_primary(paths).map_err(|(_, message)| message)?;
    let cache = SecureCache::new(paths.cache_dir.clone(), DEFAULT_CACHE_MAX_BYTES)
        .map_err(|e| e.to_string())?;
    Ok(AgentReadGateway::new(
        GatewayDeps {
            index,
            vault,
            key_ring,
        },
        cache,
    ))
}

fn count_selected_sources(args: &CollectArgs) -> usize {
    let plugin_any =
        args.plugin_bin.is_some() || args.plugin_name.is_some() || args.plugin_session.is_some();
    usize::from(args.t3_thread.is_some())
        + usize::from(args.codex_thread.is_some())
        + usize::from(args.claude_session.is_some())
        + usize::from(args.opencode_session.is_some())
        + usize::from(plugin_any)
}

fn resolve_linked_case(args: &CollectArgs) -> Result<tv_adapters::LinkedCase, String> {
    let source_count = count_selected_sources(args);
    if source_count == 0 {
        return Err(
            "specify one source: --t3-thread, --codex-thread, --claude-session, --opencode-session, or --plugin-*"
                .to_owned(),
        );
    }
    if source_count > 1 {
        return Err(
            "specify only one source flag at a time (--t3-thread, --codex-thread, --claude-session, --opencode-session, or --plugin-*)"
                .to_owned(),
        );
    }

    let codex_dir = args.codex_dir.clone().unwrap_or_else(default_codex_dir);
    if let Some(tid) = args.t3_thread.as_deref() {
        let t3_db = args.t3_db.clone().unwrap_or_else(default_t3_db);
        let t3_sess = T3Adapter::new(t3_db)
            .load_session(tid)
            .map_err(|e| e.to_string())?;
        let codex = CodexAdapter::new(codex_dir);
        let mut linked_sessions = Vec::new();
        let mut confidence = LinkConfidence::Exact;
        for (src, cid) in &t3_sess.linked_native_ids {
            if src == "codex" {
                match codex.load_session(cid) {
                    Ok(cs) => linked_sessions.push(cs),
                    Err(AdapterError::NotFound(_)) => {}
                    Err(e) => {
                        return Err(format!("failed to load linked codex session {cid}: {e}"));
                    }
                }
            }
        }
        if linked_sessions.is_empty()
            && args.heuristic_link
            && let Ok(summaries) = codex.list_summaries()
            && let Some(matched_id) = find_heuristic_codex_match(&t3_sess, &summaries)
            && let Ok(cs) = codex.load_session(&matched_id)
        {
            linked_sessions.push(cs);
            confidence = LinkConfidence::Heuristic;
        }
        return link_sessions(t3_sess, linked_sessions, confidence).map_err(|e| e.to_string());
    }
    if let Some(cid) = args.codex_thread.as_deref() {
        let sess = CodexAdapter::new(codex_dir)
            .load_session(cid)
            .map_err(|e| e.to_string())?;
        return link_sessions(sess, Vec::new(), LinkConfidence::Exact).map_err(|e| e.to_string());
    }
    if let Some(cid) = args.claude_session.as_deref() {
        let dir = args.claude_dir.clone().unwrap_or_else(default_claude_dir);
        let sess = ClaudeAdapter::new(dir)
            .load_session(cid)
            .map_err(|e| e.to_string())?;
        return link_sessions(sess, Vec::new(), LinkConfidence::Exact).map_err(|e| e.to_string());
    }
    if let Some(oid) = args.opencode_session.as_deref() {
        let db = args.opencode_db.clone().unwrap_or_else(default_opencode_db);
        let sess = OpenCodeAdapter::new(db)
            .load_session(oid)
            .map_err(|e| e.to_string())?;
        return link_sessions(sess, Vec::new(), LinkConfidence::Exact).map_err(|e| e.to_string());
    }
    if let (Some(bin), Some(name), Some(sid)) = (
        args.plugin_bin.as_ref(),
        args.plugin_name.as_deref(),
        args.plugin_session.as_deref(),
    ) {
        let adapter = PluginAdapter::new(name, bin.clone()).map_err(|e| e.to_string())?;
        let sess = adapter.load_session(sid).map_err(|e| e.to_string())?;
        return link_sessions(sess, Vec::new(), LinkConfidence::Exact).map_err(|e| e.to_string());
    }
    Err("plugin collection requires --plugin-bin, --plugin-name, and --plugin-session".to_owned())
}

fn merge_repo_policies(policies: &[ArchivePolicy]) -> Result<Option<ArchivePolicy>, String> {
    let Some(first) = policies.first() else {
        return Ok(None);
    };
    if policies.len() == 1 {
        return Ok(Some(first.clone()));
    }
    let mut class = first.classification();
    let mut allow_export = first.allow_export();
    let mut extra_patterns = BTreeSet::new();
    let mut exclude_paths = BTreeSet::new();
    for p in policies {
        class = class.ratchet(p.classification());
        allow_export = allow_export && p.allow_export();
        for pat in p.redact_extra_patterns() {
            extra_patterns.insert(pat.clone());
        }
        for ex in p.exclude_paths() {
            exclude_paths.insert(ex.clone());
        }
    }
    if class.is_vault_only() {
        allow_export = false;
    }
    let merged = json!({
        "schema_version": tv_spec::POLICY_SCHEMA_VERSION,
        "data_rights": class.data_rights(),
        "default_sensitivity": class.sensitivity(),
        "allow_export": allow_export,
        "redact_extra_patterns": extra_patterns.into_iter().collect::<Vec<_>>(),
        "exclude_paths": exclude_paths.into_iter().collect::<Vec<_>>(),
    });
    serde_json::from_value(merged)
        .map(Some)
        .map_err(|e| e.to_string())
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

async fn cmd_collect(
    paths: &VaultPaths,
    args: &CollectArgs,
    as_json: bool,
) -> Result<String, (u8, String)> {
    ensure_vault_initialized(paths).await.map_err(|e| (1, e))?;
    let linked = resolve_linked_case(args).map_err(|e| (2, e))?;
    let user_policy = paths.load_policy().map_err(|e| (2, e))?;
    let repo_policy = load_effective_repo_policy(&linked).map_err(|e| (2, e))?;
    let mut extra_patterns = Vec::new();
    if let Some(up) = &user_policy {
        extra_patterns.extend(up.redact_extra_patterns().iter().cloned());
    }
    if let Some(rp) = &repo_policy {
        extra_patterns.extend(rp.redact_extra_patterns().iter().cloned());
    }
    let redactor = RedactionEngine::new(&extra_patterns).map_err(|e| (2, e.to_string()))?;
    let index = SqliteIndex::open(&paths.index_db).map_err(|e| (1, e.to_string()))?;
    let existing = index
        .get_case(&linked.case_id)
        .map_err(|e| (1, e.to_string()))?;
    let next_rev_u32 = existing
        .as_ref()
        .map_or(1, |c| c.latest_revision.get().saturating_add(1));
    let revision = RevisionNumber::new(next_rev_u32).map_err(|e| (1, e.to_string()))?;

    let staged = stage_case(
        &linked,
        &redactor,
        None,
        &StageOptions {
            staging_root: &paths.staging_dir,
            revision,
            repo_policy: repo_policy.as_ref(),
            user_policy: user_policy.as_ref(),
            cli_data_rights: args.data_rights.map(Into::into),
            cli_sensitivity: args.sensitivity.map(Into::into),
            existing_classification: existing.as_ref().map(|c| c.classification),
            home_rules_sha: None,
            dotfiles_sha: None,
            refuse_existing_stage_dir: true,
        },
    )
    .map_err(|e| (1, e.to_string()))?;

    let manifest_bytes = fs::read(staged.stage_dir.join("manifest.json"))
        .map_err(|e| (1, format!("read staged manifest: {e}")))?;
    let manifest_sha256 = sha256_digest(&manifest_bytes).map_err(|e| (1, e.to_string()))?;
    let excerpt = staged
        .events
        .iter()
        .take(12)
        .map(|e| e.content.chars().take(240).collect::<String>())
        .collect::<Vec<_>>()
        .join("\n");
    let now = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);
    let created_at = if linked.sessions[0].created_at.is_empty() {
        now.clone()
    } else {
        linked.sessions[0].created_at.clone()
    };
    let updated_at = if linked.sessions[0].updated_at.is_empty() {
        now
    } else {
        linked.sessions[0].updated_at.clone()
    };

    let effective = index
        .record_distilled_revision(&DistilledRevisionWrite {
            manifest: staged.manifest.clone(),
            manifest_sha256,
            card: staged.card.clone(),
            sanitized_excerpt: excerpt,
            created_at,
            updated_at,
        })
        .map_err(|e| (1, e.to_string()))?;

    if effective.is_vault_only() {
        let cache = SecureCache::new(paths.cache_dir.clone(), DEFAULT_CACHE_MAX_BYTES)
            .map_err(|e| (1, e.to_string()))?;
        cache
            .purge_case(&linked.case_id)
            .map_err(|e| (1, e.to_string()))?;
    }

    Ok(format_collect_output(&staged, effective, as_json))
}

fn format_collect_output(
    staged: &tv_adapters::StagedCase,
    effective: tv_spec::Classification,
    as_json: bool,
) -> String {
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
        serde_json::to_string_pretty(&payload).unwrap_or_default()
    } else {
        format!(
            "Collected {} rev-{} ({:?}/{:?}, {} artifacts, {} events, {} blobs)",
            staged.manifest.case_id().as_str(),
            staged.manifest.revision().get(),
            effective.data_rights(),
            effective.sensitivity(),
            staged.manifest.artifacts().len(),
            staged.events.len(),
            staged.blobs.len(),
        )
    }
}

async fn cmd_status(paths: &VaultPaths, as_json: bool) -> Result<String, (u8, String)> {
    let idx = SqliteIndex::open_readonly(&paths.index_db).map_err(|e| (1, e.to_string()))?;
    let stats = idx.stats().map_err(|e| (1, e.to_string()))?;
    let meta = match OpenDalVault::fs_existing("primary", &paths.vault_dir) {
        Ok(v) => v.get_vault_meta().await.ok(),
        Err(_) => None,
    };
    if as_json {
        let payload = json!({
            "vault_home": paths.root.display().to_string(),
            "total_cases": stats.total_cases,
            "searchable_cases": stats.searchable_cases,
            "vault_only_cases": stats.vault_only_cases,
            "total_revisions": stats.total_revisions,
            "verified_revisions": stats.verified_revisions,
            "vault_meta": meta,
        });
        Ok(serde_json::to_string_pretty(&payload).unwrap_or_default())
    } else {
        Ok(format!(
            "tracevault home: {}\ncases: {} (searchable: {}, vault_only: {})\nrevisions: {} (verified: {})",
            paths.root.display(),
            stats.total_cases,
            stats.searchable_cases,
            stats.vault_only_cases,
            stats.total_revisions,
            stats.verified_revisions
        ))
    }
}

fn cmd_list(paths: &VaultPaths, limit: u32, as_json: bool) -> Result<String, (u8, String)> {
    let idx = SqliteIndex::open_readonly(&paths.index_db).map_err(|e| (1, e.to_string()))?;
    let rows = idx.list_cases(limit).map_err(|e| (1, e.to_string()))?;
    if as_json {
        let items: Vec<_> = rows
            .iter()
            .map(|c| {
                json!({
                    "case_id": c.case_id.as_str(),
                    "revision": c.latest_revision.get(),
                    "data_rights": c.classification.data_rights(),
                    "sensitivity": c.classification.sensitivity(),
                    "link_confidence": c.link_confidence,
                    "repo_id": c.repo_id,
                    "outcome": c.outcome,
                    "title": c.title,
                    "updated_at": c.updated_at,
                })
            })
            .collect();
        Ok(serde_json::to_string_pretty(&items).unwrap_or_default())
    } else if rows.is_empty() {
        Ok("No cases indexed.".to_owned())
    } else {
        Ok(rows
            .iter()
            .map(|c| {
                format!(
                    "{}  r{}  [{:?}/{:?}]  {}  {}",
                    c.case_id.as_str(),
                    c.latest_revision.get(),
                    c.classification.data_rights(),
                    c.classification.sensitivity(),
                    c.outcome,
                    c.title
                )
            })
            .collect::<Vec<_>>()
            .join("\n"))
    }
}

fn cmd_search(paths: &VaultPaths, args: SearchArgs, as_json: bool) -> Result<String, (u8, String)> {
    let idx = SqliteIndex::open_readonly(&paths.index_db).map_err(|e| (1, e.to_string()))?;
    let hits = idx
        .search_fts(&SearchQuery {
            query: args.query,
            repo_id: args.repo,
            outcome: args.outcome,
            error_tag: args.error_tag,
            date_from: args.date_from,
            date_to: args.date_to,
            limit: args.limit,
        })
        .map_err(|e| (1, e.to_string()))?;
    if as_json {
        let items: Vec<_> = hits
            .iter()
            .map(|h| {
                json!({
                    "case_id": h.case_id.as_str(),
                    "revision": h.revision.get(),
                    "title": h.title,
                    "repo_id": h.repo_id,
                    "outcome": h.outcome,
                    "link_confidence": h.link_confidence,
                    "error_tags": h.error_tags,
                    "snippet": h.snippet,
                    "updated_at": h.updated_at,
                })
            })
            .collect();
        Ok(serde_json::to_string_pretty(&items).unwrap_or_default())
    } else if hits.is_empty() {
        Ok("No matching cases.".to_owned())
    } else {
        Ok(hits
            .iter()
            .map(|h| {
                format!(
                    "{}  r{}  {}  [{}]  {}",
                    h.case_id.as_str(),
                    h.revision.get(),
                    h.outcome,
                    h.error_tags.join(","),
                    h.title
                )
            })
            .collect::<Vec<_>>()
            .join("\n"))
    }
}

async fn cmd_read(
    paths: &VaultPaths,
    args: &ReadArgs,
    as_json: bool,
) -> Result<String, (u8, String)> {
    let gw = open_sanitized_gateway(paths).map_err(|e| (1, e))?;
    let case_id = CaseId::parse(&args.case_id).map_err(|e| (2, e.to_string()))?;
    let revision = args
        .revision
        .map(RevisionNumber::new)
        .transpose()
        .map_err(|e| (2, e.to_string()))?;
    let blob_ref = args
        .blob_ref
        .as_deref()
        .map(|b| HexDigest64::parse("sha256", b))
        .transpose()
        .map_err(|e| (2, e.to_string()))?;
    let resp = gw
        .read_case(&ReadCaseRequest {
            case_id,
            revision,
            view: args.view.into(),
            offset: args.offset,
            limit: args.limit,
            blob_ref,
        })
        .await
        .map_err(|e| (1, e.to_string()))?;
    if as_json {
        Ok(serde_json::to_string_pretty(&json!({
            "case_id": resp.case_id.as_str(),
            "revision": resp.revision.get(),
            "view": resp.view.as_str(),
            "fetch_source": format!("{:?}", resp.fetch_source),
            "redacted": resp.redacted,
            "content": resp.content,
        }))
        .unwrap_or_default())
    } else {
        Ok(resp.content)
    }
}

fn cmd_gc(
    paths: &VaultPaths,
    dry_run: bool,
    execute: bool,
    as_json: bool,
) -> Result<String, (u8, String)> {
    if execute || !dry_run {
        return Err((
            2,
            "refusing gc without --dry-run (or with --execute): deletion is programmatically locked in v0.2 Milestone 1"
                .to_owned(),
        ));
    }
    let idx = SqliteIndex::open_readonly(&paths.index_db).map_err(|e| (1, e.to_string()))?;
    let report = evaluate_gc_dry_run(&idx).map_err(|e| (1, e))?;
    if as_json {
        Ok(serde_json::to_string_pretty(&report).unwrap_or_default())
    } else {
        Ok(format!(
            "GC dry-run (locked): {} artifacts inspected ({} bytes), 0 eligible, 0 reclaimable",
            report.candidate_count, report.total_bytes_inspected
        ))
    }
}

pub async fn dispatch(cli: Cli) -> CommandOutput {
    let paths = VaultPaths::resolve(cli.vault_home.as_deref(), cli.vault_dir.as_deref());
    let as_json = cli.json;

    match cli.command {
        Command::Init => from_result(
            ensure_vault_initialized(&paths)
                .await
                .map_err(|e| (1, e))
                .map(|meta| {
                    if as_json {
                        serde_json::to_string_pretty(&meta).unwrap_or_default()
                    } else {
                        format!(
                            "Initialized tracevault at {}\n  sanitized recipient: {}\n  raw recipient:       {}",
                            paths.root.display(),
                            meta.sanitized_recipient,
                            meta.raw_recipient
                        )
                    }
                }),
        ),
        Command::Status => from_result(cmd_status(&paths, as_json).await),
        Command::List { limit } => from_result(cmd_list(&paths, limit, as_json)),
        Command::Doctor => {
            let report = run_doctor(&paths).await;
            let exit_code = u8::from(!report.healthy);
            let stdout = if as_json {
                serde_json::to_string_pretty(&report).unwrap_or_default()
            } else {
                report
                    .checks
                    .iter()
                    .map(|c| {
                        format!(
                            "[{}] {}: {}",
                            if c.ok { "OK" } else { "FAIL" },
                            c.name,
                            c.detail
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            CommandOutput {
                exit_code,
                stdout,
                stderr: String::new(),
            }
        }
        Command::Collect(args) => from_result(cmd_collect(&paths, &args, as_json).await),
        Command::UploadAndVerify { case_id, revision } => {
            from_result(cmd_upload_and_verify(&paths, &case_id, revision, as_json).await)
        }
        Command::Scrub { case_id, revision } => {
            from_result(cmd_scrub(&paths, &case_id, revision, as_json).await)
        }
        Command::Search(args) => from_result(cmd_search(&paths, args, as_json)),
        Command::Read(args) => from_result(cmd_read(&paths, &args, as_json).await),
        Command::Export(args) => from_result(export_cmd::run(&paths, args, as_json).await),
        Command::Improve(args) => from_result(improve_cmd::run(&paths, &args, as_json)),
        Command::Replicate(args) => from_result(replicate_cmd::run(&paths, &args, as_json).await),
        Command::Gc { dry_run, execute } => from_result(cmd_gc(&paths, dry_run, execute, as_json)),
        Command::Mcp => match open_sanitized_gateway(&paths) {
            Ok(gw) => match serve_mcp_stdio(Arc::new(gw)).await {
                Ok(()) => CommandOutput::ok(String::new()),
                Err(e) => CommandOutput::err(1, e.to_string()),
            },
            Err(e) => CommandOutput::err(1, e),
        },
        Command::Tui => match open_sanitized_gateway(&paths) {
            Ok(gw) => match run_interactive_tui(gw).await {
                Ok(()) => CommandOutput::ok(String::new()),
                Err(e) => CommandOutput::err(1, e),
            },
            Err(e) => CommandOutput::err(1, e),
        },
    }
}
