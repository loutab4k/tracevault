mod title;

use crate::backend::Backend;
use clap::Args;
use serde_json::json;
use tv_gateway::{FetchSource, Gateway, ReadCaseRequest};
use tv_index::{IndexReader, SearchQuery, SqliteIndex};
use tv_spec::{CaseId, HexDigest64, RevisionNumber};
use tv_vault::SanitizedVaultReader;

use super::{
    CliView, classification_label, failure, invalid_argument, json_output, open_sanitized_gateway,
};
use crate::gc::evaluate_gc_dry_run;
use crate::paths::VaultPaths;
use crate::terminal_field;

/// Full-text search and structured filters.
#[derive(Debug, Args)]
pub struct SearchArgs {
    /// Full-text query. Leave empty to browse searchable cases.
    #[arg(default_value = "")]
    pub query: String,
    /// Match this repository ID exactly.
    #[arg(long)]
    pub repo: Option<String>,
    /// Select a recorded outcome, such as success or failed.
    #[arg(long)]
    pub outcome: Option<String>,
    /// Match a failure tag.
    #[arg(long)]
    pub error_tag: Option<String>,
    /// Start of the indexed update interval (inclusive).
    #[arg(long)]
    pub date_from: Option<String>,
    /// End of the indexed update interval (inclusive).
    #[arg(long)]
    pub date_to: Option<String>,
    /// Maximum number of matching cases.
    #[arg(long, default_value_t = 20)]
    pub limit: u32,
    /// Skip this many matches before returning results.
    #[arg(long, default_value_t = 0)]
    pub offset: u32,
}

/// A sanitized view and optional page or blob reference.
#[derive(Debug, Args)]
pub struct ReadArgs {
    /// Case to read from the sanitized archive.
    pub case_id: String,
    /// Read a specific revision (default: latest verified).
    #[arg(long)]
    pub revision: Option<u32>,
    /// Choose the sanitized representation.
    #[arg(long, value_enum, default_value_t = CliView::Card)]
    pub view: CliView,
    /// Start at this event or Unicode character offset.
    #[arg(long, default_value_t = 0)]
    pub offset: u32,
    /// Page size in events (default 50) or blob characters (default 8192).
    #[arg(
        long,
        default_value_t = 50,
        default_value_if("view", "blob", Some("8192")),
        hide_default_value = true
    )]
    pub limit: u32,
    /// SHA-256 reference from an event, required for blob view.
    #[arg(long, required_if_eq("view", "blob"), value_name = "SHA256")]
    pub blob_ref: Option<String>,
}

pub(super) async fn cmd_status(paths: &VaultPaths, as_json: bool) -> Result<String, (u8, String)> {
    let idx = SqliteIndex::open_readonly(&paths.index_db).map_err(|e| (1, e.to_string()))?;
    let stats = idx.stats().map_err(|e| (1, e.to_string()))?;
    if as_json {
        let meta = match Backend::open(paths) {
            Ok(v) => v.get_vault_meta().await.ok(),
            Err((2, msg)) => return Err(invalid_argument(msg)),
            Err(_) => None,
        };
        let payload = json!({
            "vault_home": paths.root.display().to_string(),
            "total_cases": stats.total_cases,
            "searchable_cases": stats.searchable_cases,
            "vault_only_cases": stats.vault_only_cases,
            "total_revisions": stats.total_revisions,
            "verified_revisions": stats.verified_revisions,
            "vault_meta": meta,
        });
        json_output(&payload)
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

pub(super) async fn cmd_list(
    paths: &VaultPaths,
    limit: u32,
    offset: u32,
    include_vault_only: bool,
    as_json: bool,
) -> super::CommandResult {
    let idx = SqliteIndex::open_readonly(&paths.index_db).map_err(failure)?;
    let rows = idx.list_cases_paged(limit, offset).map_err(failure)?;
    let mut items = Vec::new();
    let mut lines = Vec::new();
    let mut titles = title::RestrictedTitles::default();
    for row in rows {
        let masked = row.classification.is_vault_only() && !include_vault_only;
        let title = if masked {
            "[vault_only]".to_owned()
        } else if row.classification.is_vault_only() {
            titles.read(paths, &idx, &row).await?
        } else {
            row.title
        };
        if as_json {
            let mut item = json!({
                "case_id":row.case_id,"revision":row.latest_revision.get(),
                "data_rights":row.classification.data_rights(),"sensitivity":row.classification.sensitivity(),
                "link_confidence":row.link_confidence, "outcome":row.outcome,
                "title":title,"updated_at":row.updated_at,
            });
            if !masked {
                item["repo_id"] = json!(row.repo_id);
            }
            items.push(item);
        } else {
            let title = terminal_field(&title);
            let repo = row
                .repo_id
                .filter(|_| !masked)
                .map_or_else(String::new, |id| format!("  {}", terminal_field(&id)));
            lines.push(format!(
                "{}  r{}  [{}]  {}  {title}{repo}",
                row.case_id,
                row.latest_revision.get(),
                classification_label(row.classification),
                terminal_field(&row.outcome)
            ));
        }
    }
    if as_json {
        json_output(&items)
    } else if lines.is_empty() {
        Ok("No cases indexed.".to_owned())
    } else {
        Ok(lines.join("\n"))
    }
}

pub(super) fn cmd_search(
    paths: &VaultPaths,
    args: SearchArgs,
    as_json: bool,
) -> Result<String, (u8, String)> {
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
            offset: args.offset,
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
        json_output(&items)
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
                    terminal_field(&h.outcome),
                    terminal_field(&h.error_tags.join(",")),
                    terminal_field(&h.title)
                )
            })
            .collect::<Vec<_>>()
            .join("\n"))
    }
}

pub(super) async fn cmd_read(
    paths: &VaultPaths,
    args: &ReadArgs,
    as_json: bool,
) -> Result<String, (u8, String)> {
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
    if blob_ref.is_some() != matches!(args.view, CliView::Blob) {
        return Err(invalid_argument("--blob-ref requires --view blob"));
    }
    let gw = open_sanitized_gateway(paths)?;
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
        let source = match resp.fetch_source {
            FetchSource::CacheHit => "cache_hit",
            FetchSource::VaultObject => "vault_object",
        };
        let mut output = json!({
            "case_id": resp.case_id.as_str(),
            "revision": resp.revision.get(),
            "view": resp.view.as_str(),
            "fetch_source": source,
            "redacted": resp.redacted,
            "content": resp.content,
        });
        if let Some(page) = resp.page {
            output["page"] = json!({
                "offset": page.offset,
                "returned": page.returned,
                "total": page.total,
                "has_more": page.has_more,
            });
        }
        json_output(&output)
    } else {
        Ok(resp.content)
    }
}

pub(super) fn cmd_gc(
    paths: &VaultPaths,
    execute: bool,
    as_json: bool,
) -> Result<String, (u8, String)> {
    if execute {
        return Err(invalid_argument(
            "gc --execute is disabled. Run tracevault gc to preview cleanup blockers.",
        ));
    }
    let idx = SqliteIndex::open_readonly(&paths.index_db).map_err(|e| (1, e.to_string()))?;
    let report = evaluate_gc_dry_run(&idx).map_err(|e| (1, e))?;
    if as_json {
        json_output(&report)
    } else {
        Ok(format!(
            "GC dry-run (locked): {} artifacts inspected ({} bytes), 0 eligible, 0 reclaimable",
            report.candidate_count, report.total_bytes_inspected
        ))
    }
}
