use std::path::{Path, PathBuf};

use clap::{Args, Subcommand};
use tv_improve::{
    HoldoutConfig, ImproveError, ProposalEngine, SqliteProposalEngine, evaluate_holdout,
    write_proposal_atomic,
};
use tv_index::SqliteIndex;

use super::{CommandResult, failure, invalid_argument, json_output};
use crate::paths::VaultPaths;

#[derive(Debug, Args)]
pub struct ImproveArgs {
    #[arg(long, global = true, default_value_t = HoldoutConfig::default().min_cases_per_cluster)]
    pub min_cases: usize,
    #[command(subcommand)]
    pub command: ImproveCommand,
}

#[derive(Debug, Subcommand)]
pub enum ImproveCommand {
    #[command(about = "Group searchable cases by failure tag")]
    Cluster,
    #[command(about = "Draft a Fix Ladder proposal for each cluster without applying changes")]
    Propose {
        #[arg(long, help = "Also save each proposal as a Markdown file")]
        output_dir: Option<PathBuf>,
    },
    #[command(about = "Measure failure cluster coverage on held-out cases")]
    Eval {
        #[arg(long, default_value_t = HoldoutConfig::default().holdout_ratio_pct, help = "Percentage of cases to hold out (1 to 50)")]
        holdout_ratio: u8,
    },
}

fn improve_error(error: ImproveError) -> (u8, String) {
    match error {
        ImproveError::InsufficientEvidence(_) => invalid_argument(error),
        _ => failure(error),
    }
}

fn propose(
    engine: &SqliteProposalEngine<'_>,
    min_cases: usize,
    output_dir: Option<&Path>,
    as_json: bool,
) -> CommandResult {
    let drafts = engine
        .cluster_failures(min_cases)
        .map_err(improve_error)?
        .iter()
        .map(|cluster| engine.draft_proposal(cluster))
        .collect::<Result<Vec<_>, _>>()
        .map_err(improve_error)?;
    if let Some(dir) = output_dir {
        for draft in &drafts {
            write_proposal_atomic(dir, draft).map_err(improve_error)?;
        }
    }
    if as_json {
        return json_output(&drafts);
    }
    if drafts.is_empty() {
        return Ok("No qualifying failure clusters.".into());
    }
    Ok(drafts
        .into_iter()
        .map(|d| d.markdown)
        .collect::<Vec<_>>()
        .join("\n"))
}

pub(super) fn run(paths: &VaultPaths, args: &ImproveArgs, as_json: bool) -> CommandResult {
    let mut config = HoldoutConfig {
        min_cases_per_cluster: args.min_cases,
        ..HoldoutConfig::default()
    };
    if let ImproveCommand::Eval { holdout_ratio } = args.command {
        config.holdout_ratio_pct = holdout_ratio;
    }
    config.validate().map_err(invalid_argument)?;
    let index = SqliteIndex::open_readonly(&paths.index_db).map_err(failure)?;
    let engine = SqliteProposalEngine::new(&index);
    match &args.command {
        ImproveCommand::Cluster => {
            let clusters = engine
                .cluster_failures(args.min_cases)
                .map_err(improve_error)?;
            if as_json {
                return json_output(&clusters);
            }
            if clusters.is_empty() {
                return Ok("No qualifying failure clusters.".into());
            }
            Ok(clusters
                .iter()
                .map(|c| format!("{}  {}", c.error_tag, c.summary))
                .collect::<Vec<_>>()
                .join("\n"))
        }
        ImproveCommand::Propose { output_dir } => {
            propose(&engine, args.min_cases, output_dir.as_deref(), as_json)
        }
        ImproveCommand::Eval { .. } => {
            let report = evaluate_holdout(&index, &config).map_err(improve_error)?;
            if as_json {
                return json_output(&report);
            }
            Ok(format!(
                "{} training cases, {} clusters, {} holdout cases, {}/{} tagged cases covered ({:.2}%)",
                report.train_cases,
                report.train_clusters,
                report.holdout_cases,
                report.holdout_covered_cases,
                report.holdout_total_tagged_cases,
                f64::from(report.coverage_bps) / 100.0
            ))
        }
    }
}
