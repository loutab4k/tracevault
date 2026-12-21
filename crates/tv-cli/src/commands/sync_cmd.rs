use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Write};

use chrono::{DateTime, Duration, NaiveDate, Utc};
use clap::Args;
use serde::Serialize;
use tv_adapters::{DiscoveredSession, LinkedCase, SourceAdapter, hash::sha256_hex_string};
use tv_index::{IndexReader, SqliteIndex};
use tv_spec::{ArtifactState, CaseId};

use super::collect_cmd::{CollectError, LoadCaseError, collect_linked, load_linked_case};
use super::discover_cmd::discover;
use super::replicate_cmd::replicate;
use super::revision::{indexed_revision, upload};
use super::{
    CommandResult, DiscoverArgs, SecondaryArgs, failure, invalid_argument, json_output, staging,
};
use crate::paths::{VaultPaths, initialize};

/// Filters and optional backup actions for a daily archive update.
#[derive(Debug, Args)]
pub struct SyncArgs {
    #[command(flatten)]
    pub discovery: DiscoverArgs,
    /// Only sessions updated since a UTC date, RFC 3339 instant or day count such as 7d.
    #[arg(long, value_name = "DATE|Nd")]
    pub since: Option<String>,
    /// Skip sessions updated less than N minutes ago (0 disables; recommended for background sync).
    #[arg(long, value_name = "N")]
    pub min_idle_minutes: Option<u64>,
    /// Skip individual malformed, oversized, or missing sessions and continue.
    #[arg(long)]
    pub skip_errors: bool,
    /// Upload pending revisions and verify a complete restore.
    #[arg(long)]
    pub upload: bool,
    /// Remove verified staging copies after backup (requires upload).
    #[arg(long)]
    pub purge_staging: bool,
    /// A secondary destination also enables upload and verification.
    #[command(flatten)]
    pub secondary: SecondaryArgs,
}

#[derive(Default, Serialize)]
struct Summary {
    discovered: usize,
    filtered: usize,
    collected: usize,
    skipped: usize,
    errored: usize,
    uploaded: usize,
    replicated: usize,
    purged: usize,
}

enum CollectOutcome {
    Collected(CaseId),
    Skipped(CaseId),
    Filtered,
    Errored(&'static str),
}

fn instant(value: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(value)
        .map(|d| d.with_timezone(&Utc))
        .ok()
        .or_else(|| {
            NaiveDate::parse_from_str(value, "%Y-%m-%d")
                .ok()?
                .and_hms_opt(0, 0, 0)
                .map(|d| d.and_utc())
        })
}

fn since(value: &str) -> CommandResult<DateTime<Utc>> {
    let time = if let Some(days) = value.strip_suffix('d') {
        days.parse::<i64>()
            .ok()
            .filter(|n| *n >= 0)
            .and_then(Duration::try_days)
            .and_then(|span| Utc::now().checked_sub_signed(span))
    } else {
        instant(value)
    };
    time.ok_or_else(|| {
        invalid_argument(
            "invalid --since. Use YYYY-MM-DD, an RFC 3339 timestamp or a duration such as 7d.",
        )
    })
}

type Watermarks = BTreeMap<(String, String), CaseId>;

fn watermarks(index: &SqliteIndex) -> CommandResult<Watermarks> {
    let mut result = Watermarks::new();
    let mut offset = 0;
    loop {
        let cases = index.list_cases_paged(500, offset).map_err(failure)?;
        let last = cases.len() < 500;
        for case in cases {
            for item in index
                .list_artifacts(&case.case_id, case.latest_revision)
                .map_err(failure)?
            {
                // A linked Codex artifact in a T3 case is not a standalone Codex watermark.
                let digest = sha256_hex_string(item.artifact_id.as_bytes());
                let suffix = format!("_{}_{}", item.source, &digest[..8]);
                if case.case_id.as_str().ends_with(&suffix) {
                    result.insert((item.artifact_id, case.updated_at), case.case_id);
                    break;
                }
            }
        }
        if last {
            return Ok(result);
        }
        offset = offset
            .checked_add(500)
            .ok_or_else(|| failure("index offset overflow"))?;
    }
}

fn same_payload(index: &SqliteIndex, linked: &LinkedCase) -> CommandResult<bool> {
    let Some(case) = index.get_case(&linked.case_id).map_err(failure)? else {
        return Ok(false);
    };
    let items = index
        .list_artifacts(&linked.case_id, case.latest_revision)
        .map_err(failure)?;
    Ok(items.len() == linked.sessions.len()
        && linked.sessions.iter().all(|session| {
            items.iter().any(|item| {
                item.artifact_id == session.raw_artifact.artifact_id
                    && item.raw_sha256 == session.raw_artifact.raw_sha256
            })
        }))
}

fn collect_session(
    paths: &VaultPaths,
    index: &SqliteIndex,
    args: &SyncArgs,
    adapter: &dyn SourceAdapter,
    session: &DiscoveredSession,
    known: &mut Watermarks,
) -> CommandResult<CollectOutcome> {
    let key = (
        format!("{}:{}", session.source, session.native_id),
        session.updated_at.clone(),
    );
    if !session.updated_at.is_empty()
        && let Some(id) = known.get(&key)
    {
        return Ok(CollectOutcome::Skipped(id.clone()));
    }
    let linked = match load_linked_case(
        adapter,
        &session.native_id,
        &args.discovery.inputs,
        false,
        args.skip_errors,
    ) {
        Ok(linked) => linked,
        Err(LoadCaseError::ExcludedPath) => return Ok(CollectOutcome::Filtered),
        Err(LoadCaseError::Skippable(reason)) if args.skip_errors => {
            return Ok(CollectOutcome::Errored(reason));
        }
        Err(err) => return Err(failure(err.into_message())),
    };
    if session.updated_at.is_empty() && same_payload(index, &linked)? {
        return Ok(CollectOutcome::Skipped(linked.case_id));
    }
    match collect_linked(paths, index, &linked, None, None) {
        Ok(_) => {
            known.insert(key, linked.case_id.clone());
            Ok(CollectOutcome::Collected(linked.case_id))
        }
        Err(CollectError::ExcludedPath) => Ok(CollectOutcome::Filtered),
        Err(CollectError::Skippable(reason)) if args.skip_errors => {
            Ok(CollectOutcome::Errored(reason))
        }
        Err(err) => Err(err.into_command()),
    }
}

async fn backup(
    paths: &VaultPaths,
    index: &SqliteIndex,
    args: &SyncArgs,
    cases: &BTreeSet<CaseId>,
    summary: &mut Summary,
    as_json: bool,
) -> CommandResult<()> {
    for row in index.list_all_revisions().map_err(failure)? {
        let id = &row.case_id;
        if !cases.contains(id) {
            continue;
        }
        let revision = row.revision.get();
        let mut record = indexed_revision(index, id, Some(revision))?;
        if !staging::verified(record.state) {
            upload(paths, index, &record, false).await?;
            summary.uploaded += 1;
            if !as_json {
                let _ = writeln!(io::stderr().lock(), "Verified {id} rev-{revision}");
            }
            record = indexed_revision(index, id, Some(revision))?;
        }
        if args.secondary.selected()
            && matches!(
                record.state,
                ArtifactState::RestoredVerified | ArtifactState::ReplicatedSecondary
            )
        {
            replicate(paths, index, &record, &args.secondary).await?;
            summary.replicated += 1;
            if !as_json {
                let _ = writeln!(io::stderr().lock(), "Replicated {id} rev-{revision}");
            }
        }
        if args.purge_staging && staging::purge_one(paths, index, id, row.revision)? {
            summary.purged += 1;
        }
    }
    Ok(())
}

fn idle_cutoff(minutes: Option<u64>) -> CommandResult<Option<DateTime<Utc>>> {
    let Some(mins) = minutes.filter(|&n| n > 0) else {
        return Ok(None);
    };
    let signed = i64::try_from(mins).map_err(|_| {
        invalid_argument("invalid --min-idle-minutes: value exceeds supported duration range")
    })?;
    let span = Duration::try_minutes(signed).ok_or_else(|| {
        invalid_argument("invalid --min-idle-minutes: value exceeds supported duration range")
    })?;
    Utc::now()
        .checked_sub_signed(span)
        .ok_or_else(|| {
            invalid_argument("invalid --min-idle-minutes: value exceeds supported timestamp range")
        })
        .map(Some)
}

fn strict_rfc3339(value: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(value)
        .ok()
        .map(|d| d.with_timezone(&Utc))
}

pub(super) async fn run(paths: &VaultPaths, args: &SyncArgs, as_json: bool) -> CommandResult {
    let cutoff = args.since.as_deref().map(since).transpose()?;
    let min_idle_cutoff = idle_cutoff(args.min_idle_minutes)?;
    let upload = args.upload || args.secondary.selected();
    if args.purge_staging && !upload {
        return Err(invalid_argument(
            "--purge-staging requires --upload or a secondary destination",
        ));
    }
    if args.secondary.selected() {
        args.secondary.validate()?;
    }
    paths.load_validated_policy().map_err(invalid_argument)?;
    let _sync_lock = paths.acquire_sync_lock()?;
    initialize(paths).await?;
    let index = SqliteIndex::open(&paths.index_db).map_err(failure)?;
    let mut known = watermarks(&index)?;
    let mut summary = Summary::default();
    let mut cases = BTreeSet::new();
    for adapter in args.discovery.inputs.adapters(args.discovery.source) {
        let sessions = discover(adapter.as_ref())?;
        summary.discovered += sessions.len();
        if !as_json {
            let _ = writeln!(
                io::stderr().lock(),
                "{} · {} sessions",
                adapter.source_name(),
                sessions.len()
            );
        }
        for session in sessions {
            if cutoff.is_some_and(|start| instant(&session.updated_at).is_none_or(|t| t < start)) {
                summary.filtered += 1;
                continue;
            }
            if min_idle_cutoff.is_some_and(|idle_before| {
                strict_rfc3339(&session.updated_at).is_some_and(|t| t > idle_before)
            }) {
                summary.filtered += 1;
                continue;
            }
            match collect_session(paths, &index, args, adapter.as_ref(), &session, &mut known)? {
                CollectOutcome::Collected(id) => {
                    summary.collected += 1;
                    if !as_json {
                        let _ = writeln!(io::stderr().lock(), "Collected {id}");
                    }
                    cases.insert(id);
                }
                CollectOutcome::Skipped(id) => {
                    summary.skipped += 1;
                    cases.insert(id);
                }
                CollectOutcome::Filtered => {
                    summary.filtered += 1;
                }
                CollectOutcome::Errored(reason) => {
                    summary.errored += 1;
                    if !as_json {
                        let _ = writeln!(
                            io::stderr().lock(),
                            "Skipped {} {}: {reason}",
                            crate::terminal_field(&session.source),
                            crate::terminal_field(&session.native_id),
                        );
                    }
                }
            }
        }
    }
    if upload {
        backup(paths, &index, args, &cases, &mut summary, as_json).await?;
    }
    if as_json {
        json_output(&summary)
    } else {
        let errored_suffix = if summary.errored > 0 {
            format!(" · {} errored", summary.errored)
        } else {
            String::new()
        };
        Ok(format!(
            "Synced {} sessions · {} collected · {} unchanged · {} filtered{errored_suffix} · {} verified · {} replicated · {} purged",
            summary.discovered,
            summary.collected,
            summary.skipped,
            summary.filtered,
            summary.uploaded,
            summary.replicated,
            summary.purged
        ))
    }
}
